"""Plan controller — pre-flight checks and scheduling."""

from __future__ import annotations

import logging
from pathlib import Path

from dnlab_multinode.models.topology import DistributedTopology
from dnlab_multinode.models.schedule import SchedulePlan, VDResources
from dnlab_multinode.services.config import assign_sticky_management, parse_topology
from dnlab_multinode.services.persistence import load_placement_preferences
from dnlab_multinode.services.resources import extract_resources, check_images_on_hosts, vm_resources
from dnlab_multinode.services.scheduler import compute_schedule, gather_host_resources
from dnlab_multinode.services import state as state_svc
from dnlab_multinode.services.ssh import SSHClient, create_clients

log = logging.getLogger(__name__)


class PlanError(Exception):
    pass


class PlanController:
    """Orchestrates pre-flight checks and scheduling."""

    def __init__(
        self,
        topology_file: str,
        no_cache: bool = False,
        *,
        hosts_file: str | None = None,
        native_management: bool = False,
    ):
        self.topology_file = topology_file
        self.no_cache = no_cache
        self.hosts_file = hosts_file
        if type(native_management) is not bool: raise PlanError("native_management must be a boolean")
        self.native_management = native_management
        self.topo: DistributedTopology | None = None
        self.vd_resources: dict[str, VDResources] = {}
        self.plan: SchedulePlan | None = None
        self.vm_catalogs: dict = {}
        self.runtime_targets: dict = {}

    def run(self) -> SchedulePlan:
        """Execute the full planning pipeline.

        1. Parse topology
        2. Extract VD resources
        3. Check image alignment
        4. Gather host resources
        5. Compute schedule
        """
        # Phase 0: Parse
        options = {"hosts_file": self.hosts_file}
        if self.native_management: options["native_management"] = True
        self.topo = parse_topology(self.topology_file, **options)
        previous_state = state_svc.load_state(self.topo.name, Path(self.topology_file).parent)
        if previous_state is not None and previous_state.teardown_requested:
            raise PlanError(
                f"Lab '{self.topo.name}' has a pending teardown. Restore all hosts and "
                "wait for lab-cleanup to finish, or run destroy again before deploying it."
            )
        vm=any(node.kind=='vm' for node in self.topo.nodes.values())
        if self.native_management or self.topo.native_management:
            from dnlab_multinode.services.management_segments import resolve, SegmentError
            if previous_state is not None and not previous_state.management_plan:
                raise SegmentError("Native segment planning refuses implicit legacy state conversion")
            if not vm:self.topo, _ = resolve(self.topo, previous_state.management_plan if previous_state else None)
        else:
            previous_reservations = (
                previous_state.mgmt_ip_reservations if previous_state is not None else {}
            )
            reservations = assign_sticky_management(
                self.topo.nodes, self.topo.mgmt, lab_name=self.topo.name,
                ipv4_reservations=previous_reservations,
                ipv6_reservations=(previous_state.mgmt_ipv6_reservations if previous_state else {}),
                mac_reservations=(previous_state.mgmt_mac_reservations if previous_state else {}),
                duid_reservations=(previous_state.mgmt_duid_reservations if previous_state else {}),
                iaid_reservations=(previous_state.mgmt_iaid_reservations if previous_state else {}),
            )
            self.topo.raw["dnlab_mgmt_ip_reservations"] = reservations[0]
            identities = reservations[1:]
            for key, value in zip(("dnlab_mgmt_ipv6_reservations", "dnlab_mgmt_mac_reservations", "dnlab_mgmt_duid_reservations", "dnlab_mgmt_iaid_reservations"), identities):
                self.topo.raw[key] = value

        # Phase 1: Extract VD resources
        images = {name: node.image for name, node in self.topo.nodes.items()}
        vm=any(node.kind=='vm' for node in self.topo.nodes.values())
        if vm and any(node.kind!='vm' for node in self.topo.nodes.values()):
            raise PlanError('VM topology cannot fall back to container virtual devices')
        if not vm:
            self.vd_resources = extract_resources(
                images,cache_dir=Path(self.topology_file).parent,no_cache=self.no_cache,
                nodes=self.topo.nodes,resource_specs=self.topo.resource_specs)

        # Phase 2-5: Need SSH connections
        clients = create_clients(self.topo.all_hosts)
        try:
            for host,client in list(clients.items()):
                try:client.connect()
                except Exception as error:
                    if not vm:raise
                    # Availability belongs to placement. An offline worker
                    # neither requires power-on nor authorizes another backend.
                    log.warning('VM placement excludes unreachable host %s (%s)',host,type(error).__name__)
                    client.close();clients.pop(host)
            if vm and not clients:raise PlanError('No reachable host is available for native VM placement')

            # Check image alignment
            unique_images = set(images.values())
            eligible=None
            if vm:
                from dnlab_multinode.services.custom_runtime import RuntimeClient
                self.vm_catalogs={host:RuntimeClient(client).templates() for host,client in clients.items()}
                self.runtime_targets={host:dict(host=host,socket_path='/run/dnlab-runtime/runtime.sock',container_name=None)
                                      for host in clients}
                self.vd_resources,eligible=vm_resources(self.topo.nodes,self.vm_catalogs)
                if self.native_management or self.topo.native_management:
                    from dnlab_multinode.services.vm_catalog import templates_by_host,image_digest
                    from dnlab_multinode.services.management_segments import resolve
                    available=templates_by_host(self.vm_catalogs)
                    previous=previous_state.management_plan if previous_state else None
                    raw_nodes=self.topo.raw.get('topology',{}).get('nodes',{})
                    for name,node in self.topo.nodes.items():
                        retained=(previous or {}).get('assignments',{}).get(name)
                        descriptor=next(values[image_digest(node.image)] for values in available.values()
                                        if image_digest(node.image) in values)
                        if 'management_port' not in raw_nodes.get(name,{}):
                            if retained:node.management_port=retained['port']
                            elif descriptor['management']['mode']=='oob':
                                node.management_port=descriptor['management']['eligible_ports'][0]
                            else:raise PlanError('VM selected-data management requires an explicit qualified port')
                        if node.management_port not in descriptor['management']['eligible_ports']:
                            raise PlanError('VM management port differs from the qualified template')
                    self.topo,_=resolve(self.topo,previous)
            missing = {} if vm else check_images_on_hosts(unique_images, clients)
            if missing:
                lines = []
                for img, hosts in missing.items():
                    lines.append(f"  [✗] {img} not found on: {', '.join(hosts)}")
                lines.append(f"  RUN: dnlab-multinode sync-images -t {self.topology_file}")
                raise PlanError(
                    "Images not aligned across nodes:\n" + "\n".join(lines)
                )

            # Gather host resources
            host_resources = gather_host_resources(clients)

            # Compute schedule
            placement_preferences = {}
            if self.topo.persistence.backend == "local-sticky":
                placement_preferences = load_placement_preferences(
                    self.topo, Path(self.topology_file).parent,
                )
            self.plan = compute_schedule(
                self.topo,
                self.vd_resources,
                host_resources,
                placement_preferences=placement_preferences,
                **({'eligible_hosts':eligible} if vm else {}),
            )
            return self.plan

        finally:
            for client in clients.values():
                client.close()
