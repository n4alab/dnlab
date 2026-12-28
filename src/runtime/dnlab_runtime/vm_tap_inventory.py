"""Pinned readonly iproute2 inventory with numeric TAP credentials.

ip link resolves UID/GID names even with -N. ip tuntap show emits numbers;
equal numeric observations surrounding the link dump qualify their correlation.
No name lookup is used as a resource identity or a creation acknowledgement.
"""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
import re
import subprocess
import threading

from .libvirt_account_runner import open_resource
from .libvirt_account_worker import ENVIRONMENT, binary_proof
from .manifest import Conflict
from .vm_bundle import metadata, unique_pairs
from .vm_tap_device import context as namespace, request as tap_request
from .vm_template import digest, fields, require

NET='/sys/class/net'
MAX_OUTPUT=4*1024*1024
LINKS=('-j','-d','link','show')
NUMERIC=('-j','tuntap','show')


def indexed(links):
    require(type(links) is list and 1<=len(links)<=16384, 'bounded complete link inventory required')
    result={};indices=set()
    for link in links:
        require(type(link) is dict and type(link.get('ifindex')) is int and 0<link['ifindex']<2**31
            and isinstance(link.get('ifname'),str) and 0<len(link['ifname'].encode('utf8'))<=15
            and not any(char in link['ifname'] for char in ('\0','/'))
            and link['ifname'] not in result and link['ifindex'] not in indices,
            'unique complete link name/ifindex inventory required')
        result[link['ifname']]=link;indices.add(link['ifindex'])
    return result


def numeric(rows):
    require(type(rows) is list and len(rows)<=16384, 'bounded numeric TUN inventory required')
    result={}
    for row in rows:
        require(type(row) is dict and {'ifname','flags'}<=row.keys()
            and row.keys()<={'ifname','flags','user','group'}, 'numeric TUN inventory fields differ')
        name=row['ifname'];flags=row['flags']
        require(isinstance(name,str) and 0<len(name.encode('utf8'))<=15 and name not in result
            and type(flags) is list and len(flags)<=16
            and all(isinstance(flag,str) and 0<len(flag)<=64 for flag in flags)
            and len(set(flags))==len(flags) and len(set(flags)&{'tun','tap'})==1,
            'unique numeric TUN names/types required')
        require(all(type(row[key]) is int and 0<=row[key]<2**32-1 for key in ('user','group') if key in row),
            'numeric TUN UID/GID required; account names are diagnostic only')
        result[name]=deepcopy(row);result[name]['flags']=sorted(flags)
    return result


def correlate(links, before, after):
    full=indexed(links);before=numeric(before);after=numeric(after)
    if before!=after:raise Conflict('TAP ownership/flags changed during inventory')
    tun={name:link for name,link in full.items() if link.get('linkinfo',{}).get('info_kind')=='tun'}
    require(set(tun)==set(before), 'link/numeric TUN inventory is incomplete or changed')
    result=deepcopy(links)
    for link in result:
        if link['ifname'] not in tun:continue
        row=before[link['ifname']];data=link['linkinfo'].get('info_data')
        require(type(data) is dict and data.get('type') in ('tun','tap') and data['type'] in row['flags'],
            'original TUN type correlation differs')
        for key,flag in (('persist','persist'),('pi','pi'),('vnet_hdr','vnet_hdr')):
            require(type(data.get(key)) is bool and data[key]==(flag in row['flags']),
                'original TUN flag correlation differs')
        for key in ('user','group'):
            require((key in data)==(key in row), 'TUN credentials changed during link observation')
            if key in row:
                require(isinstance(data[key],str) or type(data[key]) is int and data[key]==row[key],
                    'TUN numeric credential correlation differs')
                data[key]=row[key]
    return result


class TapInventory:
    def __init__(self, profile, context, *, read_context, run=subprocess.run, opener=open_resource):
        fields(profile,('path','sha256','identity'),'TAP inventory executable')
        require(profile['path']=='/usr/bin/ip' and digest(profile['sha256'])
            and type(profile['identity']) is list and len(profile['identity'])==8
            and all(type(value) is int and value>=0 for value in profile['identity'])
            and all(callable(fn) for fn in (read_context,run,opener)), 'pinned iproute2 inventory profile required')
        self.profile,self.context=deepcopy(profile),namespace(context)
        self.read_context,self.run,self.opener=read_context,run,opener
        self._local=threading.local()

    @property
    def _layout_snapshot(self):
        return getattr(self._local,'snapshot',None)

    @_layout_snapshot.setter
    def _layout_snapshot(self,value):
        self._local.snapshot=value

    def _binary_identity(self,fd):
        require(list(metadata(os.fstat(fd)))==self.profile['identity'],
                'original iproute2 inode/metadata changed')

    def _scope(self):
        if self.read_context()!=self.context:raise Conflict('original TAP inventory namespace changed')
        current=os.stat('/proc/thread-self/ns/net')
        if (current.st_dev,current.st_ino)!=(self.context['device'],self.context['inode']):
            raise Conflict('inventory thread belongs to another namespace')

    def _binary(self, fd):
        require(list(binary_proof(fd,self.profile['sha256']))==self.profile['identity'],
            'original iproute2 inode/metadata changed')

    def _query(self, fd, arguments):
        require(arguments in (LINKS,NUMERIC), 'fixed readonly TAP query required')
        self._scope();self._binary_identity(fd)
        result=self.run([self.profile['path'],*arguments],executable='/proc/self/fd/'+str(fd),
            pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env=deepcopy(ENVIRONMENT),cwd='/',close_fds=True,timeout=5,check=False)
        self._scope();self._binary_identity(fd)
        require(type(result.returncode) is int and result.returncode==0 and result.stderr==b''
            and isinstance(result.stdout,bytes) and 0<len(result.stdout)<=MAX_OUTPUT,
            'complete bounded readonly iproute2 response required: '+json.dumps(dict(
                query=list(arguments),exit_code=result.returncode,
                stderr=result.stderr.decode('utf8','replace')[:512] if isinstance(result.stderr,bytes) else 'invalid stderr',
                stdout_bytes=len(result.stdout) if isinstance(result.stdout,bytes) else None),sort_keys=True))
        try:return json.loads(result.stdout,object_pairs_hook=unique_pairs)
        except (UnicodeError,ValueError) as error:raise Conflict('invalid readonly iproute2 JSON') from error

    def _fresh(self):
        self._scope()
        with self.opener(self.profile['path']) as fd:
            # Authenticate this pinned executable once at each end of the
            # three-query observation, retaining metadata checks per query.
            self._binary(fd)
            before=self._query(fd,NUMERIC);links=self._query(fd,LINKS);after=self._query(fd,NUMERIC)
            value=correlate(links,before,after)
            self._scope();self._binary(fd)
        self._scope()
        return value

    @staticmethod
    def _sysfs_link(fd,name):
        def read(field,*,optional=False):
            try:child=os.open(field,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            except FileNotFoundError:
                if optional:return None
                raise
            try:
                raw=os.read(child,4097)
                require(len(raw)<=4096 and b'\0' not in raw,'bounded original TAP kernel attribute required')
                return raw.decode('utf8').strip()
            finally:os.close(child)
        def number(field,*,base=10):
            try:return int(read(field),base)
            except (ValueError,TypeError) as error:raise Conflict('invalid original TAP kernel number') from error
        flags=number('flags',base=16);index=number('ifindex');mtu=number('mtu')
        require(index>0 and 68<=mtu<=65535 and flags>=0,'original TAP kernel link fields required')
        result=dict(ifname=name,ifindex=index,address=read('address'),mtu=mtu,
                    ifalias=read('ifalias'),flags=[label for bit,label in
                    ((1,'UP'),(2,'BROADCAST'),(8,'LOOPBACK'),(16,'POINTOPOINT'),
                     (64,'RUNNING'),(128,'NOARP'),(256,'PROMISC'),(512,'ALLMULTI'),
                     (4096,'MULTICAST'),(65536,'LOWER_UP'),(131072,'DORMANT')) if flags&bit])
        try:master=os.open('master',os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=fd)
        except FileNotFoundError:pass
        else:
            try:
                child=os.open('ifindex',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=master)
                try:result['master']=int(os.read(child,32))
                finally:os.close(child)
            finally:os.close(master)
        raw=read('tun_flags',optional=True)
        if raw is not None:
            try:tun=int(raw,16)
            except ValueError as error:raise Conflict('invalid original TUN kernel flags') from error
            require(tun&3 in (1,2),'original TUN kernel type required')
            data=dict(type='tap' if tun&2 else 'tun',pi=not bool(tun&0x1000),
                      vnet_hdr=bool(tun&0x4000),multi_queue=bool(tun&0x100),persist=bool(tun&0x800))
            for field,key in (('owner','user'),('group','group')):
                value=number(field)
                require(-1<=value<2**32-1,'original numeric TUN credential required')
                if value!=-1:data[key]=value
            result['linkinfo']=dict(info_kind='tun',info_data=data)
        return result

    def link(self,name):
        # Ownership is a local kernel observation, not a sysfs enumeration by
        # iproute2 that can fail while an unrelated ephemeral TAP disappears.
        require(isinstance(name,str) and re.fullmatch('[A-Za-z][A-Za-z0-9_-]{0,14}',name),
                'original TAP name required')
        self._scope();path=NET+'/'+name
        try:fd=os.open(path,os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
        except FileNotFoundError:
            self._scope();return []
        try:
            info=os.fstat(fd);identity=(info.st_dev,info.st_ino)
            value=self._sysfs_link(fd,name)
            require(self._sysfs_link(fd,name)==value,'original TAP kernel attributes changed during observation')
            visible=os.stat(path)
            require(identity==(visible.st_dev,visible.st_ino),'original TAP kernel path replaced')
            self._scope();return [value]
        finally:os.close(fd)

    def __call__(self):
        self._scope()
        if self._layout_snapshot is not None:
            return deepcopy(self._layout_snapshot)
        return self._fresh()

    @contextmanager
    def observe_layout(self, requests):
        """Bracket readonly checks of one TAP set with fresh kernel inventories.

        Device descriptors, process witnesses and ownership checks still run
        for every endpoint. Only their link dump is shared inside this block;
        no mutation or snapshot reuse outside the block is permitted.
        """
        require(type(requests) is list and 0<len(requests)<=65
                and self._layout_snapshot is None, 'one non-nested TAP layout observation required')
        selected=[tap_request(value) for value in requests]
        names={value['name'] for value in selected};indices={value['ifindex'] for value in selected}
        require(len(names)==len(indices)==len(selected), 'distinct original TAP layout required')
        def projection(rows):
            return sorted((row for row in rows if row['ifname'] in names or row['ifindex'] in indices),
                          key=lambda row:row['ifindex'])
        before=self._fresh()
        self._layout_snapshot=deepcopy(before)
        try:
            yield
        finally:
            self._layout_snapshot=None
        require(projection(self._fresh())==projection(before),
                'original TAP layout changed during observation')
