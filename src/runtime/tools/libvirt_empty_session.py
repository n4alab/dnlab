"""Qualify the all-domain inventory of the original dedicated libvirtd."""

from copy import deepcopy
import subprocess
from urllib.parse import urlencode

from dnlab_runtime.libvirt_account_runner import open_resource
from dnlab_runtime.libvirt_account_worker import binary_proof
from dnlab_runtime.libvirt_activation import steps, owned_domains
from dnlab_runtime.manifest import Conflict, fingerprint
from dnlab_runtime.vm_template import digest


class EmptySessionInventory:
    def __init__(self, installation, *, binary, sockets, read_generation,
                 opener=open_resource, run=subprocess.run):
        if (set(binary) != {'path', 'sha256'} or binary['path'] != '/usr/bin/virsh'
                or not digest(binary['sha256'])):
            raise Conflict('original virsh binary proof required')
        self.installation = deepcopy(installation)
        self.binary = deepcopy(binary)
        self.sockets, self.read_generation = sockets, read_generation
        self.opener, self.run = opener, run

    def __call__(self, value, receipts):
        source = self.installation
        expected = fingerprint(source)
        if (value['installation'] != source or value['installation_sha256'] != expected
                or [item['spec'] for item in value['items']] != steps(source['profile'])
                or set(receipts) != {item['spec']['key'] for item in value['items']}
                or any(item['phase'] != 'confirmed' or not item['proof']
                       or receipts[item['spec']['key']] != item['proof'] for item in value['items'])):
            raise Conflict('confirmed activation required before listing dedicated domains')
        item = next(item for item in value['items'] if item['spec'].get('role') == 'libvirtd')
        read = self.read_generation(value, item, item['proof'])
        original = item['proof']['identity']['service']
        if read() != original:
            raise Conflict('original libvirtd generation differs before domain query')
        profile = source['profile']
        environment = dict(profile['client_environment'], HOME=profile['session']['state_root'],
                           PATH='/usr/bin:/bin', LC_ALL='C', LANG='C')
        with (self.opener(self.binary['path']) as executable,
              self.sockets.pin(item['spec'], original['process']['pid']) as (socket_fd, endpoint)):
            binary_proof(executable, self.binary['sha256'])
            if endpoint != original['socket']:
                raise Conflict('original libvirtd socket differs before domain query')
            uri = 'qemu+unix:///session?' + urlencode(
                dict(socket=f'/proc/self/fd/{socket_fd}', mode='legacy'))
            def query(arguments):
                argv=[self.binary['path'],'--readonly','--quiet','--connect',uri,*arguments]
                try:
                    response=self.run(argv,executable=f'/proc/self/fd/{executable}',
                        pass_fds=(executable,socket_fd),stdin=subprocess.DEVNULL,
                        capture_output=True,env=environment,cwd='/',timeout=5,check=False)
                except (OSError,subprocess.TimeoutExpired) as error:
                    raise Conflict('readonly dedicated domain query failed') from error
                if response.returncode!=0 or response.stderr!=b'':
                    raise Conflict('readonly dedicated domain query failed')
                return response.stdout
            domains=self.observe(query)
        if read() != original:
            raise Conflict('original libvirtd generation differs after domain query')
        return dict(installation_sha256=expected, domains=domains,
                    service_proofs_sha256=fingerprint([item['proof'] for item in value['items']]))


    def observe(self,query):
        if query(['list','--all','--uuid'])!=b'':
            raise Conflict('readonly dedicated domain query did not prove an empty session')
        return []


class OwnedSessionInventory(EmptySessionInventory):
    """Readonly inventory of only the original inactive persistent domains."""
    def __init__(self,installation,*,admission,source_reader,**options):
        super().__init__(installation,**options)
        self.admission=deepcopy(admission);self.reader=source_reader
        self.expected=owned_domains(admission)
        if not self.expected or not callable(source_reader):raise Conflict('original owned domain reader required')

    def _sources(self):
        for value in self.admission['definitions']:
            if self.reader(value['birth']['creator_operation_id'])!=value:
                raise Conflict('original persisted domain journal changed')

    def observe(self,query):
        from dnlab_runtime.libvirt_observer import xml_fingerprint
        self._sources();uuids=[row['uuid'] for row in self.expected]
        def listed(arguments):
            raw=query(arguments)
            if not isinstance(raw,bytes) or len(raw)>100*80:raise Conflict('bounded original domain inventory required')
            try:values=raw.decode('ascii').splitlines()
            except UnicodeDecodeError as error:raise Conflict('invalid dedicated domain inventory') from error
            # virsh may leave a single blank separator line; duplicates and
            # all non-empty unexpected values remain visible to the comparison.
            return sorted(value for value in values if value)
        for _ in range(2):
            if (listed(['list','--all','--uuid'])!=uuids
                    or listed(['list','--inactive','--uuid'])!=uuids
                    or listed(['list','--all','--autostart','--uuid'])!=[]):
                raise Conflict('only original inactive non-autostart domains admitted')
            for original in self.admission['definitions']:
                xml=query(['dumpxml','--inactive',original['birth']['uuid']])
                if not isinstance(xml,bytes) or not 0<len(xml)<=1024*1024:
                    raise Conflict('bounded original domain XML required')
                if xml_fingerprint(xml.decode('utf-8'),original['birth'])!=original['creation_ack']['persistent_sha256']:
                    raise Conflict('original inactive domain XML changed')
                key='save/'+original['creation_ack']['name']+'.save'
                saved=self.admission.get('managed_saves',{}).get(key)
                if saved is not None:
                    from dnlab_runtime.vm_managed_save import saved_configuration
                    xml=query(['managedsave-dumpxml',original['birth']['uuid']])
                    if (not isinstance(xml,bytes) or not 0<len(xml)<=1024*1024
                            or saved_configuration(xml.decode('utf-8'),original)!=saved['configuration_sha256']):
                        raise Conflict('original managed-save XML differs in daemon inventory')
        self._sources()
        return deepcopy(self.expected)
