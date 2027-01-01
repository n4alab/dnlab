"""Destroy controller — teardown in reverse order."""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from dnlab_multinode.models.state import DeploymentState
from dnlab_multinode.services import (
    jumphost, dns as dns_svc, netsetup, state as state_svc, vxlan,
    realnet as realnet_svc, runtime_links as runtime_links_svc,
    runtime_relay as runtime_relay_svc, mgmt_network as mgmt_network_svc,
)
from dnlab_multinode.services.progress import ProgressCallback, make_timer
from dnlab_multinode.services.ssh import SSHClient

log = logging.getLogger(__name__)


class DestroyError(Exception):
    pass


class DestroyController:
    """Orchestrates the full teardown sequence from saved state."""

    def __init__(
        self,
        topology_file: str,
        *,
        hosts_file: str | None = None,
        progress: ProgressCallback | None = None,
    ):
        self.topology_file = topology_file
        self.hosts_file = hosts_file
        self._state: DeploymentState | None = None
        self._clients: dict[str, SSHClient] = {}
        self._errors: list[str] = []
        self._realnet_detach_verified = False
        self._progress = make_timer(progress)

    def _phase(self, phase: str, detail: str, fn, *args, **kwargs):
        self._progress.emit(phase, "start", detail=detail)
        try:
            result = fn(*args, **kwargs)
        except Exception as exc:
            self._progress.emit(phase, "error", detail=str(exc))
            raise
        self._progress.emit(phase, "ok", detail=f"{detail} — done")
        return result

    def run(self) -> None:
        """Execute the full teardown pipeline."""
        self._realnet_detach_verified = False
        self._progress.emit("destroy", "start", detail="Destroying lab")
        state_dir = Path(self.topology_file).parent

        from dnlab_multinode.services.config import parse_topology
        topo = parse_topology(self.topology_file, hosts_file=self.hosts_file)

        self._state = state_svc.load_state(topo.name, state_dir)
        if not self._state:
            log.warning("No deployment state found for '%s' — nothing to destroy", topo.name)
            self._progress.emit(
                "destroy", "ok",
                detail=f"No state for '{topo.name}' — nothing to destroy",
            )
            return

        from dnlab_multinode.services.native_public import backend
        native=backend(self._state)=='custom'
        if native and any(r.kind!='vm' for r in {**self._state.retired_native_nodes,**self._state.node_runtime}.values()):
            raise DestroyError('Native whole-lab teardown requires complete qualified runtime intents; Containerlab fallback refused')

        # Persist the caller's intent before making any remote change. If a
        # host is down, lab-cleanup can safely finish this exact teardown once
        # the host returns instead of losing ownership information.
        self._phase(
            "destroy-intent", "Persisting teardown intent",
            self._mark_teardown_requested, state_dir,
        )

        from dnlab_multinode.services.ssh import create_clients
        hosts=topo.all_hosts
        if native:
            from dnlab_multinode.services.lab_cleanup import expected_artifacts_from_state
            required=set(self._state.scheduling)|{r.host for r in {**self._state.retired_native_nodes,**self._state.node_runtime}.values()}
            required.update(a.host for a in expected_artifacts_from_state(self._state) if a.host)
            if self._state.mgmt:required.update(self._state.mgmt.infrastructure.get('plans',{}))
            required.add('master')
            if required-set(hosts):raise DestroyError('Native retirement owner host unavailable')
            hosts={name:hosts[name] for name in required}
        self._clients = create_clients(hosts)
        try:
            for client in self._clients.values():
                try:
                    client.connect()
                except Exception as e:
                    log.error("Cannot connect to %s: %s", client.name, e)
                    self._errors.append(f"SSH connect failed: {client.name}: {e}")
                    self._progress.emit(
                        "ssh-connect", "error",
                        host=client.name, detail=str(e),
                    )

            if self._errors:
                raise DestroyError("Complete preflight failed: an infrastructure host is unavailable; no teardown started")
            if self._state.mgmt:
                self._phase("management-preflight", "Verifying management ownership on every host",
                            netsetup.preflight_management, self._state, self._clients)
            self._phase("realnet-preflight", "Verifying RealNet ownership on every host",
                        realnet_svc.preflight_realnets, self._state.lab_name,
                        self._clients, self._state.realnets)

            if native:
                self._phase('destroy-native-vms','Retiring original native VM laboratory',
                            self._destroy_native_vms,state_dir)

            from dnlab_multinode.services.realnet_cleanup import detach_realnet_attachments
            self._phase("detach-realnet-data", "Detaching verified RealNet data ports",
                        detach_realnet_attachments,self._state.lab_name,self._clients,self._state.realnets,
                        checkpoint=lambda:state_svc.save_state(self._state,state_dir),runtime_links=self._state.runtime_links)
            self._realnet_detach_verified = True

            self._phase("destroy-jumphost", "Removing jump host", self._destroy_jumphost)
            self._phase("destroy-dns", "Removing DNS container", self._destroy_dns)
            self._phase("destroy-runtime-relay", "Removing runtime relays", self._destroy_runtime_relays)
            if not native:
                self._phase("destroy-legacy-logging", "Removing legacy logging containers", self._destroy_legacy_logging)
                self._phase("destroy-runtime-links", "Removing runtime dataplane links", self._destroy_runtime_links)
                self._phase("destroy-dnlab", "Destroying containerlab", self._destroy_clab)
            self._phase("destroy-mgmt-anchor", "Destroying management anchors", self._destroy_mgmt_anchors)
            self._phase("destroy-realnet", "Removing real_net infrastructure", self._destroy_realnets)
            self._phase("destroy-vxlan", "Removing dataplane VxLAN", self._destroy_vxlan_dataplane)
            # Docker owns the bridge while the management network exists, so
            # remove the managed network before deleting the bridge/VRF.
            self._phase("destroy-mgmt-network", "Removing mgmt Docker network", self._destroy_mgmt_network, topo)
            self._phase("destroy-mgmt", "Removing mgmt infrastructure", self._destroy_mgmt, topo)
            self._phase("cleanup-hosts", "Cleaning master /etc/hosts", self._destroy_master_hosts_entry, topo)

            if self._errors:
                self._finalize_state(topo.name, state_dir)
                log.warning("Destroy completed with %d errors:", len(self._errors))
                for err in self._errors:
                    log.warning("  %s", err)
                self._progress.emit(
                    "destroy", "ok",
                    detail=(
                        f"Destroyed with {len(self._errors)} non-fatal errors; "
                        "lab-cleanup will reconcile the pending teardown"
                    ),
                    data={"errors": list(self._errors)},
                )
            else:
                if native:
                    from dnlab_multinode.services.lab_cleanup import _finalize_requested_teardowns
                    latest=state_svc.load_state(topo.name,state_dir)
                    if latest is None:raise DestroyError('Original VM teardown state disappeared before verification')
                    result=_finalize_requested_teardowns({topo.name:latest},state_dir,topo,clients=self._clients)
                    if state_svc.load_state(topo.name,state_dir) is not None:
                        raise DestroyError(result.get(topo.name,'Native teardown verification remains pending'))
                else:self._finalize_state(topo.name, state_dir)
                log.info("Lab '%s' destroyed cleanly", topo.name)
                self._progress.emit("destroy", "ok", detail=f"Lab '{topo.name}' destroyed cleanly")

        except Exception as exc:
            self._progress.emit("destroy", "error", detail=str(exc))
            raise
        finally:
            for client in self._clients.values():
                client.close()

    def _mark_teardown_requested(self, state_dir: Path) -> None:
        assert self._state is not None
        self._state.teardown_requested = True
        state_svc.save_state(self._state, state_dir)

    def _destroy_native_vms(self,state_dir: Path) -> None:
        from dnlab_multinode.services.runtime_cleanup import Delegate,management_cleanup_guard
        assert self._state is not None
        self._cancel_unpublished_vm_batches(state_dir)
        with management_cleanup_guard(self._state.lab_name,self._state,state_dir):
            delegate=Delegate(self._state,self._clients,state_dir)
            try:
                delegate.preflight([]);delegate.fence()
                if not delegate.advance():raise DestroyError('Original VM retirement remains pending')
                delegate.seal()
            finally:delegate.close()
        latest=state_svc.load_state(self._state.lab_name,state_dir)
        if latest is None:raise DestroyError('Original VM retirement state missing')
        self._state=latest

    def _cancel_unpublished_vm_batches(self,state_dir):
        """Continue original batch cancellation before the normal lab fence."""
        from .runtime_deploy import RuntimeInitialDeployment
        from .runtime_publication import cancelled_candidate
        from ..services import native_public,runtime_lab_closure
        if self._state.node_runtime or self._state.retired_native_nodes:return
        store=native_public.store_for(state_dir)
        try:
            epoch=(runtime_lab_closure.get(store,self._state.lab_name) or {}).get('generation',1)
            def client(target):
                from ..services.custom_runtime import RuntimeClient
                return RuntimeClient(self._clients[target['host']],socket_path=target['socket_path'],container_name=target['container_name'])
            batch=RuntimeInitialDeployment(store,client,management_clients=self._clients)
            for row in store.db.execute('SELECT request_id FROM initial_batches WHERE lab=?',(self._state.lab_name,)).fetchall():
                key=row[0];members=batch.members(self._state.lab_name,key)
                if all(m['request'].get('lab_generation',1)!=epoch for m in members):continue
                if any(m['request'].get('schema_version')!=2 or m['request'].get('lab_generation',1)!=epoch for m in members):
                    raise DestroyError('original VM batch generation differs')
                batch.cancel(self._state.lab_name,key);deadline=time.monotonic()+60
                with store.executing(self._state.lab_name,'initial-deployment:all'):
                    while batch.get(self._state.lab_name,key)['phase']!='cancelled':
                        if time.monotonic()>=deadline:raise DestroyError('Original VM batch cancellation remains pending')
                        batch.cancel_advance(self._state.lab_name,key)
                        if batch.get(self._state.lab_name,key)['phase']!='cancelled':time.sleep(.1)
                    self._state=cancelled_candidate(batch,self._state.lab_name,key,self._state)
                    state_svc.save_state(self._state,state_dir)
        finally:store.close()

    def _finalize_state(self, lab_name: str, state_dir: Path) -> None:
        assert self._state is not None
        if self._errors:
            state_svc.save_state(self._state, state_dir)
            return
        state_svc.delete_state(lab_name, state_dir)

    # ── Phase 1: Jump host ───────────────────────────────────────────

    def _destroy_jumphost(self):
        if not self._state.jumphost:
            return

        log.info("Teardown: removing jump host")
        jh = self._state.jumphost
        host = jh.node
        if host not in self._clients:
            raise DestroyError(f"Cannot remove jumphost: host '{host}' not connected; teardown retained")

        try:
            if not jh.generation: raise DestroyError("Unqualified legacy jumphost coordinator generation")
            jumphost.preflight_jumphost_cleanup(self._state.lab_name, self._clients[host], jh.container, jh.generation)
            jumphost.destroy_jumphost(self._state.lab_name, self._clients[host], jh.generation)
        except Exception as e:
            self._errors.append(f"Jumphost removal: {e}")
            log.error("Jumphost removal failed: %s", e)
            raise DestroyError("Jumphost cleanup pending; dependent infrastructure retained") from e

    # ── Phase 1b: DNS container ─────────────────────────────────────

    def _destroy_dns(self):
        if not self._state.dns:
            return

        log.info("Teardown: removing centralized DNS container")
        host = self._state.dns.node
        if host not in self._clients:
            self._errors.append(f"Cannot remove DNS: host '{host}' not connected")
            raise DestroyError("DNS host unavailable; dependent infrastructure retained")

        try:
            dns_svc.destroy_dns(self._state.lab_name, self._clients[host], self._state.dns.generation)
        except Exception as e:
            self._errors.append(f"DNS removal: {e}")
            log.error("DNS removal failed: %s", e)
            raise DestroyError("DNS cleanup pending; dependent infrastructure retained") from e

    def _destroy_runtime_relays(self):
        if not self._state.runtime_relays:
            return
        log.info("Teardown: removing runtime relay sidecars")
        try:
            runtime_relay_svc.destroy_runtime_relays(
                self._state.lab_name, self._clients, self._state.runtime_relays,
            )
        except Exception as e:
            self._errors.append(f"Runtime relay removal: {e}")
            log.error("Runtime relay removal failed: %s", e)
            raise DestroyError("Runtime relay cleanup pending; dependent infrastructure retained") from e

    def _destroy_legacy_logging(self):
        """Best-effort cleanup for labs deployed before runtime relay logging."""
        lab_name = self._state.lab_name
        log.info("Teardown: removing legacy syslog/log-shipper artifacts")
        for host_name, client in self._clients.items():
            try:
                client.run(f"docker rm -f dnlab-{lab_name}-log-shipper 2>/dev/null", check=False)
            except Exception as e:
                log.debug("[%s] legacy log-shipper cleanup ignored: %s", host_name, e)
        master = self._clients.get("master")
        if master is None:
            return
        try:
            master.run(f"docker rm -f dnlab-{lab_name}-syslog 2>/dev/null", check=False)
        except Exception as e:
            log.debug("legacy syslog cleanup ignored: %s", e)
        try:
            master.run(f"docker volume rm dnlab-{lab_name}-logs 2>/dev/null", check=False)
        except Exception as e:
            log.debug("legacy syslog volume cleanup ignored: %s", e)

    # ── Phase 2: containerlab destroy ────────────────────────────────

    def _destroy_clab(self):
        if not self._state.scheduling and not self._state.node_runtime:
            return

        log.info("Teardown: destroying containerlab on all hosts")

        def _destroy_topology(host_name, topology_file):
            if host_name not in self._clients:
                return f"Host '{host_name}' not connected"
            try:
                self._clients[host_name].destroy_clab(topology_file)
                log.info("[%s] containerlab destroy OK: %s", host_name, topology_file)
                return None
            except Exception as e:
                return f"[{host_name}] clab destroy: {e}"

        targets = []
        if self._state.node_runtime:
            targets = [
                (runtime.host, runtime.topology_file)
                for runtime in self._state.node_runtime.values()
                if runtime.host and runtime.topology_file
            ]
        else:
            targets = [
                (host_name, hs.topology_file)
                for host_name, hs in self._state.scheduling.items()
                if hs.topology_file
            ]

        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            futures = {
                pool.submit(_destroy_topology, h, path): (h, path)
                for h, path in targets
            }
            for f in as_completed(futures):
                err = f.result()
                if err:
                    self._errors.append(err)

    def _destroy_mgmt_anchors(self):
        if not self._state.mgmt_anchors:
            return

        log.info("Teardown: destroying management anchors")

        def _destroy_anchor(host_name, topology_file):
            if host_name not in self._clients:
                return f"Host '{host_name}' not connected"
            try:
                self._clients[host_name].destroy_clab(topology_file)
                log.info("[%s] mgmt anchor destroy OK: %s", host_name, topology_file)
                return None
            except Exception as e:
                return f"[{host_name}] mgmt anchor destroy: {e}"

        targets = [
            (anchor.host, anchor.topology_file)
            for anchor in self._state.mgmt_anchors.values()
            if anchor.host and anchor.topology_file
        ]
        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            futures = {
                pool.submit(_destroy_anchor, h, path): (h, path)
                for h, path in targets
            }
            for f in as_completed(futures):
                err = f.result()
                if err:
                    self._errors.append(err)

    # ── Phase 3: Runtime links / VxLAN dataplane ─────────────────────

    def _destroy_runtime_links(self):
        if not self._state.runtime_links:
            return
        log.info("Teardown: removing runtime dataplane links")
        for link in self._state.runtime_links:
            if (self._realnet_detach_verified and link.link_type=='real_net' and link.state=='down'
                    and link.resource_identities.get('realnet_attachment_operation',{}).get('phase')=='cleaned'):
                # All-host guarded detach already confirmed the exact attempt.
                continue
            try:
                runtime_links_svc.delete_link(
                    link,
                    self._clients,
                    set_carriers=False,
                )
            except Exception as e:
                self._errors.append(f"runtime link delete {link.id}: {e}")

    def _destroy_realnets(self):
        if not self._state.realnets:
            return
        try:
            realnet_svc.destroy_realnets(
                self._state.lab_name, self._clients, self._state.realnets,
                checkpoint=lambda: state_svc.save_state(self._state, Path(self.topology_file).parent),
            )
        except Exception as e:
            self._errors.append(f"real_net removal: {e}")
            log.error("real_net removal failed: %s", e)

    def _destroy_vxlan_dataplane(self):
        if not self._state.vxlan_dataplane:
            return

        log.info("Teardown: removing dataplane VxLAN tunnels")
        for vl in self._state.vxlan_dataplane:
            for side_key in ["side_a", "side_b"]:
                side = vl.__dict__.get(side_key, {})
                if not isinstance(side, dict):
                    continue
                node = side.get("node", "")
                iface = side.get("iface", "")
                if not (node and iface and node in self._clients):
                    continue
                try:
                    vxlan._delete_vxlan_iface(self._clients[node], iface, node, vxlan_id=vl.id)
                except Exception as e:
                    self._errors.append(f"VxLAN iface delete vx-{iface}@{node}: {e}")

    # ── Phase 4: Mgmt infrastructure ────────────────────────────────

    def _destroy_mgmt(self, topo):
        if not self._state.mgmt: return
        if self._errors:
            raise DestroyError("Earlier cleanup failed; management infrastructure retained")
        netsetup.destroy_management(self._state, self._clients,
            checkpoint=lambda: state_svc.save_state(self._state, Path(self.topology_file).parent))

    # ── Phase 5: Docker network ──────────────────────────────────────

    def _destroy_mgmt_network(self, topo):
        if self._errors: raise DestroyError('Earlier cleanup failed; Docker management networks retained')
        netsetup.network_action(self._state,self._clients,'cleanup',
            checkpoint=lambda:state_svc.save_state(self._state,Path(self.topology_file).parent))

    # ── Phase 6: Master /etc/hosts cleanup ──────────────────────────

    def _destroy_master_hosts_entry(self, topo):
        master = self._clients.get("master")
        if not master:
            return
        try:
            jumphost.remove_master_hosts_entry(master, self._state.lab_name)
        except Exception as e:
            self._errors.append(f"Master /etc/hosts cleanup: {e}")
            log.error("Master /etc/hosts cleanup failed: %s", e)
