"""Public VM descriptors consumed by the existing placement and compiler.

No asset paths, guest bootstrap data, host TAP names or execution callbacks.
The immutable reference binds the full host-owned bundle; this projection is
not itself a replacement for the runtime's authenticated template admission.
"""
from copy import deepcopy
import re

from .custom_runtime import CustomRuntimeError


def _require(condition, message):
    if not condition:raise CustomRuntimeError(message)


def image_digest(image):
    _require(isinstance(image,str) and re.fullmatch(r'sha256:[0-9a-f]{64}',image),
             'immutable VM image reference required')
    return image[7:]


def validate_catalog(raw, *, journal_id=None):
    _require(isinstance(raw,dict) and set(raw)=={'schema_version','journal_id','templates'}
             and type(raw['schema_version']) is int and raw['schema_version']==2
             and isinstance(raw['journal_id'],str) and re.fullmatch('[0-9a-f]{32}',raw['journal_id'])
             and (journal_id is None or raw['journal_id']==journal_id)
             and isinstance(raw['templates'],list), 'original VM catalog envelope required')
    digests=set()
    for item in raw['templates']:
        _require(isinstance(item,dict) and set(item)=={'template_sha256','id','hardware','management','shutdown_method'},
                 'public VM descriptor fields differ')
        digest=image_digest('sha256:'+str(item['template_sha256']))
        _require(digest not in digests and isinstance(item['id'],str)
                 and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,62}',item['id'])
                 and item['shutdown_method'] in ('acpi','openwrt-serial-poweroff'),
                 'distinct VM template and qualified ordinary shutdown required')
        digests.add(digest)
        hw=item['hardware']
        _require(isinstance(hw,dict) and set(hw)=={'arch','machine','cpu','vcpus','memory_mib','nics'}
                 and hw['arch']=='x86_64' and isinstance(hw['machine'],str)
                 and re.fullmatch(r'pc-i440fx-[0-9]+\.[0-9]+(?:\.[0-9]+)?',hw['machine'])
                 and isinstance(hw['cpu'],str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',hw['cpu'])
                 and all(type(hw[k]) is int and hw[k]>0 for k in ('vcpus','memory_mib'))
                 and isinstance(hw['nics'],list) and 1<=len(hw['nics'])<=256,
                 'qualified VM hardware descriptor required')
        ports=set();guests=set();addresses=set();oob=set()
        for nic in hw['nics']:
            _require(isinstance(nic,dict) and set(nic)=={'id','model','guest_name','role','address'}
                     and all(isinstance(nic[k],str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',nic[k]) for k in ('id','model'))
                     and isinstance(nic['guest_name'],str) and nic['guest_name'] and not any(ord(c)<32 for c in nic['guest_name'])
                     and nic['role'] in ('oob','data'), 'qualified ordered VM NIC descriptor required')
            address=nic['address']
            _require(isinstance(address,dict) and set(address)=={'bus','slot','function'}
                     and all(type(address[k]) is int and 0<=address[k]<=limit for k,limit in
                             (('bus',255),('slot',31),('function',7))), 'qualified VM PCI address required')
            pci=tuple(address[k] for k in ('bus','slot','function'))
            _require(nic['id'] not in ports and nic['guest_name'] not in guests and pci not in addresses,
                     'distinct VM ports, guest names and PCI addresses required')
            ports.add(nic['id']);guests.add(nic['guest_name']);addresses.add(pci)
            if nic['role']=='oob':oob.add(nic['id'])
        mgmt=item['management']
        _require(isinstance(mgmt,dict) and set(mgmt)=={'mode','eligible_ports'}
                 and isinstance(mgmt['eligible_ports'],list) and mgmt['eligible_ports']
                 and all(isinstance(p,str) and p in ports for p in mgmt['eligible_ports'])
                 and len(set(mgmt['eligible_ports']))==len(mgmt['eligible_ports'])
                 and (mgmt['mode']=='oob' and len(oob)==1 and set(mgmt['eligible_ports'])==oob
                      or mgmt['mode']=='selected-data' and not oob), 'qualified VM management descriptor required')
    return deepcopy(raw)


def templates_by_host(catalogs):
    _require(isinstance(catalogs,dict) and catalogs,'admitted host VM catalogs required')
    result={};originals={}
    for host,raw in catalogs.items():
        catalog=validate_catalog(raw)
        result[host]={item['template_sha256']:item for item in catalog['templates']}
        for digest,item in result[host].items():
            _require(digest not in originals or originals[digest]==item,
                     'same immutable VM template has inconsistent host descriptors')
            originals[digest]=item
    return result


def catalog_for_host(config, host='master'):
    """Read one configured host only; catalog browsing never wakes workers."""
    from .ssh import create_clients
    from .custom_runtime import RuntimeClient
    hosts={config.master.name:config.master,**config.workers}
    _require(host in hosts,'VM catalog host is not in the configured inventory')
    clients=create_clients({host:hosts[host]});client=clients[host]
    try:
        client.connect()
        return dict(host=host,catalog=RuntimeClient(client).templates())
    finally:client.close()
