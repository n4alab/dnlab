"""Read-only initial native workload compilation from existing placement.

Network/services/link phases remain coordinator-owned. GUI WebUI declarations
are access metadata, not an implicit request for Docker port publication.
"""
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
import ipaddress
import re

from . import generator,runtime_links,warm_links
from .runtime_operations import RuntimeOperationError,digest
from .webui_bindings import runtime_binding
from dnlab_multinode.utils.naming import micro_vd_container_name


class NativeManifestError(RuntimeOperationError):pass


def identifier(value,field):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}',value):
        raise NativeManifestError('invalid native '+field)
    return value


def edge_key(a,ia,b,ib):return tuple(sorted(((a,ia),(b,ib))))


def vm_deployment_inputs(topo,plan,*,catalogs,targets,management_plan=None):
    """Resolve normal deployment inputs using placement and existing identities.

    The resulting NIC map is persisted by the initial batch before allocation.
    No host interface name is inferred here. Unassigned workers do not enter
    management preparation merely because they occur in the hosts file.
    """
    from .config import _identity_digest
    from .management_segments import resolve
    from .vm_catalog import image_digest,templates_by_host
    from .custom_runtime import CustomRuntimeError
    topo,plan=deepcopy((topo,plan))
    assigned={host for host,row in plan.assignments.items() if row.vd_names}
    if not topo.nodes or any(n.kind!='vm' for n in topo.nodes.values()):
        raise NativeManifestError('native deployment requires a VM-only topology')
    selected=assigned|{'master'}
    if not selected<=set(topo.all_hosts) or not selected<=set(targets):
        raise NativeManifestError('assigned and infrastructure hosts require original runtime targets')
    topo.workers={h:v for h,v in topo.workers.items() if h in selected}
    plan.assignments={h:v for h,v in plan.assignments.items() if h in selected}
    node_targets={h:deepcopy(targets[h]) for h in assigned}
    placement=_placement(topo,plan,node_targets)
    try:available=templates_by_host({h:catalogs[h] for h in assigned})
    except (CustomRuntimeError,KeyError) as exc:raise NativeManifestError('assigned immutable VM catalogs required') from exc
    # Resolve the selected template port before the common management compiler
    # applies its historical eth0 default.
    descriptors={}
    for name,node in topo.nodes.items():
        descriptor=available[placement[name]].get(image_digest(node.image))
        if descriptor is None:raise NativeManifestError('assigned host lacks original immutable VM template')
        if not node.management_port and descriptor['management']['mode']=='oob':
            node.management_port=descriptor['management']['eligible_ports'][0]
        if node.management_port not in descriptor['management']['eligible_ports']:
            raise NativeManifestError('explicit qualified VM management port required')
        descriptors[name]=descriptor
    topo,model=resolve(topo,management_plan,prepare_probes=management_plan is None)
    identities={}
    for name,node in sorted(topo.nodes.items()):
        ports={}
        for nic in descriptors[name]['hardware']['nics']:
            seed=_identity_digest(topo.name,node,'vm-nic:'+nic['id'])
            mac=node.mgmt_mac if nic['id']==node.management_port else ':'.join(['02']+[f'{v:02x}' for v in seed[:5]])
            ports[nic['id']]=dict(mac=mac,mtu=1500,link_state='up')
        identities[name]=ports
    # The existing initial compiler validates the full map and reserves it in
    # the batch before allocation; input resolution does not repeat admission.
    return dict(topology=topo,plan=plan,management_plan=model,nic_identities=identities,
                targets=node_targets,management_targets={h:deepcopy(targets[h]) for h in selected},
                catalogs={h:deepcopy(catalogs[h]) for h in assigned})


def compile_vm_initial(topo,plan,*,batch_id,targets,catalogs,nic_identities,
                       lab_generation=1,management_plan=None,management_services=None):
    """Compile existing placement into native VM intents and logical links.

    NIC identities are supplied by the existing address/identity owner, never
    invented here. Physical endpoints are intentionally absent until the
    original runtime publishes authenticated interface bindings.
    """
    from .vm_catalog import image_digest,templates_by_host
    from .custom_runtime import CustomRuntimeError
    topo,plan,targets=deepcopy((topo,plan,targets))
    identifier(topo.name,'lab');identifier(batch_id,'batch')
    if plan.lab_name!=topo.name or not topo.nodes:raise NativeManifestError('complete original lab placement required')
    if type(lab_generation) is not int or lab_generation<1:raise NativeManifestError('invalid lab generation')
    if not isinstance(nic_identities,dict) or set(nic_identities)!=set(topo.nodes):
        raise NativeManifestError('complete original VM NIC identities required')
    try:available=templates_by_host(catalogs)
    except CustomRuntimeError as error:raise NativeManifestError(str(error)) from error
    placement=_placement(topo,plan,targets)
    if set(placement.values())-set(available):raise NativeManifestError('assigned host VM catalog missing')
    resolved_management=None
    if topo.native_management or topo.management_networks or management_plan is not None:
        from .management_segments import resolve
        from .config import ConfigError
        try:topo,resolved_management=resolve(topo,management_plan)
        except ConfigError as error:raise NativeManifestError(str(error)) from error
    members=[];ports={};management=[];macs=set()
    for name in sorted(topo.nodes):
        vd=topo.nodes[name];identifier(name,'node')
        if (vd.name!=name or vd.kind!='vm' or vd.env or vd.extra
                or (topo.node_overrides or {}).get(name) or (topo.node_features or {}).get(name)):
            raise NativeManifestError('explicit VM template topology required; container attributes are unsupported')
        try:digest_value=image_digest(vd.image)
        except CustomRuntimeError as error:raise NativeManifestError(str(error)) from error
        descriptor=available[placement[name]].get(digest_value)
        if descriptor is None:raise NativeManifestError('assigned host lacks original immutable VM template')
        nics=descriptor['hardware']['nics'];ports[name]={nic['id'] for nic in nics}
        selected=vd.management_port
        if not selected and descriptor['management']['mode']=='oob':
            selected=descriptor['management']['eligible_ports'][0]
        if selected not in descriptor['management']['eligible_ports']:
            raise NativeManifestError('explicit qualified VM management port required')
        identities=nic_identities[name]
        if not isinstance(identities,dict) or set(identities)!=ports[name]:
            raise NativeManifestError('exact original template NIC identities required')
        for nic in identities.values():
            if (not isinstance(nic,dict) or set(nic)!={'mac','mtu','link_state'}
                    or not isinstance(nic['mac'],str) or not re.fullmatch('[0-9a-f]{2}(?::[0-9a-f]{2}){5}',nic['mac'])
                    or int(nic['mac'][:2],16)&1 or nic['mac']=='00:00:00:00:00:00' or nic['mac'] in macs
                    or type(nic['mtu']) is not int or not 576<=nic['mtu']<=9216 or nic['link_state'] not in ('up','down')):
                raise NativeManifestError('distinct qualified VM MAC, MTU and carrier required')
            macs.add(nic['mac'])
        if identities[selected]['mac']!=vd.mgmt_mac:
            raise NativeManifestError('VM management MAC differs from original ledger')
        segment=topo.management_networks[vd.management_network] if resolved_management is not None else topo.mgmt
        addresses={}
        for family in (4,6):
            address=getattr(vd,'mgmt_ipv'+str(family))
            if not address:continue
            try:valid=ipaddress.ip_address(address).version==family
            except ValueError:valid=False
            if not valid:raise NativeManifestError('invalid original VM management address')
            addresses['ipv'+str(family)]=address
        management.append(dict(node=name,host=placement[name],port=selected,
                               network=segment.network,mac=vd.mgmt_mac,**addresses))
        request=dict(schema_version=2,lab_id=topo.name,node_id=name,lab_generation=lab_generation,
            request_id='initial-'+digest({'batch':batch_id,'node':name})[:40],action='start',expected_revision=0,
            spec=dict(kind='vm',template_sha256=digest_value,management_port=selected,interfaces=deepcopy(identities)))
        members.append(dict(request=request,target=targets[placement[name]]))
    occupied=set();links=[]
    selected_ports={item['node']:item['port'] for item in management}
    def endpoint(node,port):
        # Topology ports refer to stable template IDs, including NOSs whose
        # guest display names contain slashes. Never interpret them as TAPs.
        if node not in ports or port not in ports[node] or port==selected_ports[node] or (node,port) in occupied:
            raise NativeManifestError('data link must own a distinct non-management template port')
        occupied.add((node,port));return dict(node=node,port=port)
    cross={edge_key(l.source_node,l.source_iface,l.target_node,l.target_iface):l for l in plan.cross_host_links}
    for link in topo.links:
        host_a,host_b=placement[link.source],placement[link.target]
        item=dict(link_type='same_host' if host_a==host_b else 'cross_host',host_a=host_a,host_b=host_b,
                  endpoint_a=endpoint(link.source,link.source_iface),endpoint_b=endpoint(link.target,link.target_iface))
        if host_a!=host_b:item['vxlan_id']=cross[edge_key(link.source,link.source_iface,link.target,link.target_iface)].vxlan_id
        links.append(item)
    for link in topo.real_net_links:
        links.append(dict(link_type='real_net',host_a=placement[link.node],
                          endpoint_a=endpoint(link.node,link.iface),real_net=link.real_net))
    source=dict(members=members,links=links,management_attachments=management,
                runtime_journals={host:catalogs[host]['journal_id'] for host in sorted(set(placement.values()))},
                webui_wishlist=deepcopy(topo.webui_wishlist))
    if resolved_management is not None:
        from .management_services import compile_services
        from .config import ConfigError
        source['management_plan']=resolved_management
        external=topo.jumphost_net
        try:
            source['management_services']=compile_services(resolved_management,{
                'network':external.network,'bridge':external.bridge,
                'subnet':external.ipv4_subnet,'gateway':external.ipv4_gw},previous=management_services)
        except ConfigError as error:
            raise NativeManifestError(str(error)) from error
    return {**source,'fingerprint':digest(source)}


def bind_vm_interfaces(compilation, owners, observed):
    """Resolve logical ports only from original completed runtime publications.

    ``owners`` comes from the existing batch binding reader; ``observed`` is
    read through its journal-bound RuntimeClient. This performs no allocation,
    backend admission or network mutation. Native link controllers still check
    their relevant kernel identities at the actual mutation boundary.
    """
    from .custom_runtime import validate_vm_binding,CustomRuntimeError
    if (compilation.get('fingerprint')!=digest({k:v for k,v in compilation.items() if k!='fingerprint'})
            or not isinstance(owners,dict) or not isinstance(observed,dict)):
        raise NativeManifestError('original VM compilation and interface owners required')
    members={m['request']['node_id']:m for m in compilation['members']}
    if set(members)!=set(owners) or set(members)!=set(observed):
        raise NativeManifestError('complete original VM interface publications required')
    endpoints={};contexts={};names=set();indices=set()
    for node,member in members.items():
        request,target=member['request'],member['target'];host=target['host'];owner=owners[node];actual=observed[node]
        expected=owner.get('vm_binding')
        try:validate_vm_binding(expected,journal_id=compilation['runtime_journals'][host],
                                template_sha256=request['spec']['template_sha256'])
        except (CustomRuntimeError,KeyError) as error:raise NativeManifestError('original completed VM owner differs') from error
        if (owner.get('workload_type')!='vm' or owner.get('birth_request_id')!=request['request_id']
                or type(owner.get('revision')) is not int or owner['revision']<1
                or type(actual.get('schema_version')) is not int or actual['schema_version']!=2
                or owner.get('journal_id')!=expected['journal_id'] or actual.get('journal_id')!=expected['journal_id']
                or actual.get('vm_binding')!=expected or actual.get('lab_id')!=request['lab_id']
                or actual.get('node_id')!=node or actual.get('revision')!=owner.get('revision')
                or host in contexts and contexts[host]!=actual.get('context')):
            raise NativeManifestError('VM interface publication differs from original application binding')
        contexts[host]=deepcopy(actual['context'])
        ports=actual.get('interfaces')
        if not isinstance(ports,list) or len(ports)!=len(request['spec']['interfaces']):
            raise NativeManifestError('complete original VM ports required')
        mapping={}
        for port in ports:
            if not isinstance(port,dict) or port.get('id') not in request['spec']['interfaces'] or port['id'] in mapping:
                raise NativeManifestError('original VM port mapping differs')
            nic=request['spec']['interfaces'][port['id']]
            name=port.get('host_interface');index=port.get('ifindex')
            if (not isinstance(name,str) or not re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,14}',name)
                    or type(index) is not int or index<=0 or (host,name) in names
                    or (host,index) in indices
                    or any(port.get(k)!=v for k,v in nic.items())):
                raise NativeManifestError('VM kernel endpoint differs from original NIC identity')
            names.add((host,name));indices.add((host,index));mapping[port['id']]=deepcopy(port)
        endpoints[node]=mapping
    def endpoint(value):
        port=endpoints[value['node']][value['port']]
        return dict(node_id=value['node'],port=value['port'],host_interface=port['host_interface'],
                    ifindex=port['ifindex'],expected_node_revision=owners[value['node']]['revision'])
    links=[]
    for original in compilation['links']:
        link=deepcopy(original);link['endpoint_a']=endpoint(original['endpoint_a'])
        if 'endpoint_b' in original:link['endpoint_b']=endpoint(original['endpoint_b'])
        links.append(link)
    management=[]
    for original in compilation['management_attachments']:
        port=endpoints[original['node']][original['port']]
        management.append({**deepcopy(original),'host_interface':port['host_interface'],'ifindex':port['ifindex']})
    return dict(compilation_fingerprint=compilation['fingerprint'],owners=deepcopy(owners),
                contexts=contexts,links=links,management_attachments=management)


def _placement(topo,plan,targets):
    nodes=set(topo.nodes)
    placement={}
    for host,assignment in plan.assignments.items():
        if host not in topo.all_hosts or assignment.host_name!=host:raise NativeManifestError('unknown or inconsistent scheduled host')
        for node in assignment.vd_names:
            if node not in nodes or node in placement:raise NativeManifestError('placement must contain every node exactly once')
            placement[node]=host
    if set(placement)!=nodes:raise NativeManifestError('placement is incomplete')
    hosts=set(placement.values())
    if not isinstance(targets,dict) or set(targets)!=hosts:raise NativeManifestError('complete assigned runtime targets required')
    for host,target in targets.items():
        if (not isinstance(target,dict) or set(target)!={'host','socket_path','container_name'} or target['host']!=host
                or not isinstance(target['socket_path'],str) or not target['socket_path'].startswith('/')):
            raise NativeManifestError('runtime target differs from assigned host')
        if target['container_name'] is not None:
            identifier(target['container_name'],'runtime container')
    desired=Counter(edge_key(l.source,l.source_iface,l.target,l.target_iface) for l in topo.links)
    scheduled=Counter()
    for link in plan.local_links:
        if (link.source not in nodes or link.target not in nodes or placement[link.source]!=placement[link.target]):
            raise NativeManifestError('local link does not match placement')
        scheduled[edge_key(link.source,link.source_iface,link.target,link.target_iface)]+=1
    for link in plan.cross_host_links:
        if (link.source_node not in nodes or link.target_node not in nodes
                or placement[link.source_node]!=link.source_host or placement[link.target_node]!=link.target_host
                or link.source_host==link.target_host):raise NativeManifestError('cross-host link does not match placement')
        scheduled[edge_key(link.source_node,link.source_iface,link.target_node,link.target_iface)]+=1
    if desired!=scheduled:raise NativeManifestError('schedule link footprint differs from topology')
    for link in topo.real_net_links:
        if link.node not in nodes or link.real_net not in topo.real_nets or link.host!=placement[link.node]:
            raise NativeManifestError('RealNet data attachment does not match placement')
    return placement


def compile_initial(topo,plan,*,batch_id,targets,resolved_images=None,node_options=None,
                    webui_allocations=None,revisions=None,lab_generation=1,management_plan=None,management_services=None):
    """Compile all Linux members without SSH, image resolution or mutation.

    ``resolved_images`` entries bind an original image reference to an already
    resolved immutable image. ``node_options`` accepts explicit native command
    arrays and stop timeouts; unqualified Containerlab attributes are refused.
    Each target explicitly selects the host runtime with ``container_name=None``
    or a named runtime container. Missing/invalid names never imply host fallback.
    """
    topo,plan,targets=deepcopy(topo),deepcopy(plan),deepcopy(targets)
    identifier(topo.name,'lab');identifier(batch_id,'batch')
    if plan.lab_name!=topo.name:raise NativeManifestError('schedule belongs to another lab')
    if type(lab_generation) is not int or lab_generation<1:raise NativeManifestError('invalid lab generation')
    resolved_images=deepcopy(resolved_images or {});node_options=deepcopy(node_options or {})
    revisions=deepcopy(revisions or {});allocations=deepcopy(webui_allocations or {})
    nodes=set(topo.nodes)
    if not nodes:raise NativeManifestError('initial deployment requires nodes')
    for mapping in (resolved_images,node_options,revisions,allocations):
        if not isinstance(mapping,dict) or set(mapping)-nodes:raise NativeManifestError('unknown node in compilation input')
    if set(topo.webui_wishlist)-nodes:raise NativeManifestError('unknown WebUI node')
    resolved_management = None
    if (topo.native_management or topo.management_networks or 'management_networks' in (topo.raw or {})
            or any(v.management_network != 'default' or v.management_port for v in topo.nodes.values())):
        from .management_segments import resolve
        from .config import ConfigError
        try:
            if management_plan is not None and topo.raw.get('dnlab_management_plan') is not None and management_plan != topo.raw['dnlab_management_plan']:
                raise ConfigError('management ledger differs from resolved topology plan')
            topo, resolved_management = resolve(topo, management_plan if management_plan is not None else (topo.raw or {}).get('dnlab_management_plan'))
        except ConfigError as error:
            raise NativeManifestError(str(error)) from error
    elif management_plan is not None or management_services is not None:
        raise NativeManifestError('management ledger requires an opt-in management topology')
    placement=_placement(topo,plan,targets)
    endpoints={node:[] for node in nodes};used=set();host_names=set()
    links=runtime_links.build_runtime_links(topo,plan)
    for link in links:
        for side in ('a','b'):
            edge=getattr(link,'endpoint_'+side)
            if 'node' not in edge:continue  # RealNet infrastructure is data only.
            node,iface=edge['node'],edge['iface'];host=getattr(link,'host_'+side);name=getattr(link,'host_endpoint_'+side)
            if host!=placement[node]:raise NativeManifestError('runtime link host differs from placement')
            if (node,iface) in used:raise NativeManifestError('data port has multiple owners')
            if iface in ('eth0','lo',topo.nodes[node].management_port) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,14}',iface):
                raise NativeManifestError('native data port is invalid or reserved for management')
            if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,14}',name) or (host,name) in host_names:
                raise NativeManifestError('native host endpoint is invalid or duplicated')
            used.add((node,iface));host_names.add((host,name))
            endpoints[node].append({'host_interface':name,'node_interface':iface})
    members=[]
    for name in sorted(nodes):
        vd=topo.nodes[name];identifier(name,'node')
        if vd.name!=name or vd.kind!='linux':raise NativeManifestError('only explicit native Linux nodes are qualified')
        if (topo.node_overrides or {}).get(name) or (topo.node_features or {}).get(name):
            raise NativeManifestError('native node assets/features are not qualified')
        if warm_links.capacity_for_node(topo,name):raise NativeManifestError('native warm-port adapter is not qualified')
        if resolved_management is not None and vd.management_port != 'eth0':
            raise NativeManifestError('native selected management port requires adapter qualification')
        selected = topo.management_networks[vd.management_network] if resolved_management is not None else topo.mgmt
        default = topo.mgmt
        try:
            topo.mgmt = selected
            generated=generator._build_node_dict(topo,name)
        finally:
            topo.mgmt = default
        # No guessing shell/entrypoint/binds/privilege/NOS defaults or accepting
        # nonfunctional native publication merely to satisfy a start request.
        if generated.get('ports'):raise NativeManifestError('explicit native port publication on dnlab-vrf is not qualified')
        if set(generated)-{'kind','image','mgmt-ipv4','mgmt-ipv6','env','ports'}:
            raise NativeManifestError('native topology attributes require an adapter qualification: '+name)
        image=vd.image
        if name in resolved_images:
            resolution=resolved_images[name]
            if not isinstance(resolution,dict) or set(resolution)!={'source','image'} or resolution['source']!=vd.image:
                raise NativeManifestError('resolved image source differs from topology')
            if re.fullmatch(r'(?:[^\s@]+@)?sha256:[0-9a-f]{64}',vd.image) and resolution['image']!=vd.image:
                raise NativeManifestError('pinned topology image cannot be replaced')
            image=resolution['image']
        if not isinstance(image,str) or not re.fullmatch(r'(?:[^\s@]+@)?sha256:[0-9a-f]{64}',image):
            raise NativeManifestError('image requires an explicit immutable resolution: '+name)
        env=generated.get('env',{})
        if not isinstance(env,dict) or any(not isinstance(k,str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',k) or not isinstance(v,str) for k,v in env.items()):
            raise NativeManifestError('native environment requires explicit string values')
        management={'network':identifier(selected.network,'management network')}
        if not vd.mgmt_ipv4 or not vd.mgmt_mac:raise NativeManifestError('resolved management IPv4 and stable MAC required')
        for field,family in (('mgmt_ipv4',4),('mgmt_ipv6',6)):
            value=getattr(vd,field)
            if not value:continue
            try:address=ipaddress.ip_address(value)
            except ValueError:raise NativeManifestError('invalid resolved management address') from None
            if address.version!=family:raise NativeManifestError('management address family differs')
            management['ipv'+str(family)]=value
        mac=vd.mgmt_mac
        if not re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}',mac) or int(mac[:2],16)&1 or mac=='00:00:00:00:00:00':
            raise NativeManifestError('invalid resolved management MAC')
        management['mac']=mac
        spec={'kind':'linux','image':image,'container_name':identifier(micro_vd_container_name(topo.name,name),'VD container'),
              'management':management,'env':deepcopy(env),'endpoints':sorted(endpoints[name],key=lambda e:e['node_interface'])}
        options=node_options.get(name,{})
        if not isinstance(options,dict) or set(options)-{'command','stop_timeout'}:raise NativeManifestError('unqualified native execution options')
        if 'command' in options and (not isinstance(options['command'],list) or not options['command'] or any(not isinstance(v,str) for v in options['command'])):
            raise NativeManifestError('native command must be an explicit nonempty string array')
        if 'stop_timeout' in options and (type(options['stop_timeout']) is not int or not 1<=options['stop_timeout']<=900):
            raise NativeManifestError('invalid native stop timeout')
        spec.update(deepcopy(options))
        revision=revisions.get(name,0)
        if type(revision) is not int or revision<0:raise NativeManifestError('invalid initial node revision')
        request={'schema_version':1,'lab_id':topo.name,'node_id':name,'lab_generation':lab_generation,
                 'request_id':'initial-'+digest({'batch':batch_id,'node':name})[:40],
                 'action':'start','expected_revision':revision,'spec':spec}
        members.append({'request':request,'target':deepcopy(targets[placement[name]])})
    for entries in allocations.values():
        if not isinstance(entries,list):raise NativeManifestError('invalid WebUI allocations')
        for entry in entries:runtime_binding(entry)  # Preserve validated metadata, no implicit publish.
    image_resolutions={m['request']['node_id']:{'source':topo.nodes[m['request']['node_id']].image,'image':m['request']['spec']['image']} for m in members}
    source={'members':members,'links':[asdict(link) for link in links],'image_resolutions':image_resolutions,
            'webui_wishlist':deepcopy(topo.webui_wishlist),'webui_allocations':allocations}
    if resolved_management is not None:
        from .management_services import compile_services
        source['management_plan'] = resolved_management
        external = topo.jumphost_net
        try:
            source['management_services'] = compile_services(resolved_management, {
                'network':external.network, 'bridge':external.bridge,
                'subnet':external.ipv4_subnet, 'gateway':external.ipv4_gw}, previous=management_services)
        except ConfigError as error:
            raise NativeManifestError(str(error)) from error
    return {**source,'fingerprint':digest(source)}
