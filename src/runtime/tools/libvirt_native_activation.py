"""Wire the original activation journal to one live native supervisor."""

from contextlib import ExitStack, contextmanager, suppress
from copy import deepcopy
import json

from dnlab_runtime.libvirt_activation_bus import BusStartPlan
from dnlab_runtime.libvirt_activation_controller import ActivationController
from dnlab_runtime.libvirt_activation_events import ActivationEventMonitor
from dnlab_runtime.libvirt_activation_runner import ActivationProcessRunner, ActivationWorkerObserver
from dnlab_runtime.manifest import Conflict, fingerprint
from tools.libvirt_bus_worker_runner import BusStartProcessRunner, BusWorkerObserver, NativeActivationRunner
from tools.libvirt_empty_session import EmptySessionInventory, OwnedSessionInventory
from tools.libvirt_initial_state import InitialSessionState
from tools.libvirt_service_generation import NativeServiceObserver, ServiceSocketReader
from tools.libvirt_service_units import ServiceUnitReader, observe_service_files
from tools.libvirt_systemd_events import open_activation_stream


class OriginalMonitor:
    """Bind the live monitor after the journal assigns the original step nonces."""

    def __init__(self):
        self.monitor = None
        self.resume = None
        self.resume_observe = None
        self.resume_verify = None
        self.resume_journal = None

    def _saved_resume(self,reference,request):
        if self.resume is None:return None
        record=self.resume['monitors'].get(request['spec']['unit'])
        if record is None:return None
        if record['reference']!=reference:return None
        row=self.resume_journal.db.execute('SELECT payload,fingerprint FROM libvirt_activation_event_monitors WHERE activation_id=? AND nonce=?',
            (request['activation_id'],request['nonce'])).fetchone()
        if (row is None or json.loads(row['payload'])!=record or fingerprint(record)!=row['fingerprint']
                or record['request']!=request):raise Conflict('original resume monitor changed')
        return record

    def verify(self, reference, request):
        record=self._saved_resume(reference,request)
        if record is not None:
            if record['proof'] is not None:
                if not callable(self.resume_verify) or self.resume_verify(record) is not True:
                    raise Conflict('confirmed original service process pin changed')
            elif (self.resume_journal.db.execute('SELECT 1 FROM libvirt_activation_commands WHERE activation_id=? AND nonce=?',
                    (request['activation_id'],request['nonce'])).fetchone() is not None):
                raise Conflict('unused resume monitor acquired a command')
            return True
        return self.monitor is not None and self.monitor.verify(reference, request)

    def read_original(self, reference, request):
        record=self._saved_resume(reference,request)
        if record is not None:
            if record['proof'] is None:raise Conflict('unused monitor has no original service proof')
            service=self.resume_observe(deepcopy(request),deepcopy(record['invocation']))
            if service!=record['proof']['service']:raise Conflict('confirmed service changed during resume')
            return deepcopy(record['proof'])
        if self.monitor is None:
            raise Conflict('original native activation monitor unavailable')
        return self.monitor.read_original(reference, request)


def close_worker_pipes(runner):
    for live in runner.live.values():
        process = live['process']
        for stream in (process.stdin, process.stdout, process.stderr):
            with suppress(OSError):
                stream.close()


@contextmanager
def open_native_activation(journal, installation, *, root, operation, window, binary,
                           reload_profile, start_profile, sources_sha256, bus_inventory,
                           read_context, source_reader, resources, inventory, virsh, files, unit_query,
                           prestart_reference=None, predecessor_id=None, state_admission=None, resume_reference=None,
                           owned_definition_reader=None):
    """Prepare and bind an activation, leaving all command releases to the caller."""
    installation = deepcopy(installation)
    bus_inventory = deepcopy(bus_inventory)
    context = installation['context']
    if context != bus_inventory['context'] or read_context() != context:
        raise Conflict('original native activation context differs')
    planner = BusStartPlan(dict(kind='dbus-start-v1', worker_sha256=start_profile['worker']['sha256'],
                                library_sha256=bus_inventory['proof']['library']['object']['sha256']))
    monitor = OriginalMonitor()
    with ExitStack() as lifetime:
        reload_observer = ActivationWorkerObserver(journal)
        lifetime.callback(reload_observer.close)
        start_observer = BusWorkerObserver(journal)
        lifetime.callback(start_observer.close)

        def verify_connection(reference, connection):
            return monitor.monitor is not None and stream.signals.verify_worker_connection(reference, connection)

        reload_runner = ActivationProcessRunner(journal, profile=reload_profile, observer=reload_observer)
        start_runner = BusStartProcessRunner(journal, profile=start_profile, observer=start_observer,
                                            inventory=bus_inventory, sources_sha256=sources_sha256,
                                            verify_connection=verify_connection)
        lifetime.callback(close_worker_pipes, reload_runner)
        lifetime.callback(close_worker_pipes, start_runner)
        runner = NativeActivationRunner(reload_runner, start_runner)
        socket_reader = ServiceSocketReader(root, installation)
        lifetime.callback(socket_reader.close)
        initial_state = None

        def read_generation(value, item, receipt):
            return controller._generation_observer(value, item, receipt)

        owned=state_admission is not None and state_admission.get('binding',{}).get('kind')=='postboot-owned-state-v1'
        if owned:
            empty=OwnedSessionInventory(installation,admission=state_admission,source_reader=owned_definition_reader,
                binary=virsh,sockets=socket_reader,read_generation=read_generation)
        else:
            if owned_definition_reader is not None:raise Conflict('owned domain reader requires explicit admission')
            empty=EmptySessionInventory(installation,binary=virsh,sockets=socket_reader,read_generation=read_generation)

        def check_resources(value, receipts):
            proof = resources(value, receipts)
            initial_state(receipts)
            return proof

        controller = ActivationController(
            journal, installation, operation=operation, window=window, binary=binary,
            runner=runner, source_reader=source_reader, monitor=monitor, resources=check_resources,
            inventory=inventory, empty=empty, command_builder=planner)
        if predecessor_id is None:
            if state_admission is not None:raise Conflict('postboot state requires explicit predecessor')
            initial_state = InitialSessionState(root, installation)
        else:
            from tools.libvirt_postboot_state import PostBootEmptyState,PostBootOwnedState
            if owned:
                initial_state=PostBootOwnedState(root,installation,controller.driver.read(predecessor_id),
                    originals=state_admission['definitions'],source_reader=owned_definition_reader,approved=state_admission,
                    managed_saves=state_admission.get('managed_saves'))
            else:
                initial_state=PostBootEmptyState(root,installation,controller.driver.read(predecessor_id),approved=state_admission)
            if state_admission is None:raise Conflict('approved postboot state required before native preparation')
        unit_reader = ServiceUnitReader(installation, query=unit_query,
                                        files=lambda: observe_service_files(files, installation))

        def correlate(request, subscription, event):
            value = controller.driver.read(operation)
            matches = [item for item in value['items'] if controller.monitor_request(value, item) == request]
            if len(matches) != 1:
                raise Conflict('original native start step differs')
            command = planner(installation, matches[0], operation, binary)
            return start_runner.jobs.correlate(command, subscription, event)

        with journal.execution_lock:
            if resume_reference is not None and prestart_reference is not None:
                raise Conflict('one explicit activation recovery mode required')
            if resume_reference is not None:
                from dnlab_runtime.libvirt_activation_prestart import confirmed_prefix,retire_unstarted_tail
                reference=controller._reference(resume_reference)
                resumed=confirmed_prefix(controller,resume_reference)
            else:
                resumed=None
                reference = (controller.prepare() if predecessor_id is None
                             else controller.prepare_successor(predecessor_id,state_admission=state_admission))
            if prestart_reference is not None:
                from dnlab_runtime.libvirt_activation_prestart import retire_unused_monitors
                retire_unused_monitors(controller, prestart_reference)
            with journal.lock:
                already_bound = journal.db.execute(
                    'SELECT 1 FROM libvirt_activation_monitor_bindings WHERE activation_id=?',
                    (operation,)).fetchone()
                event_table = journal.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='libvirt_activation_event_monitors'"
                ).fetchone()
                already_registered = event_table and journal.db.execute(
                    'SELECT 1 FROM libvirt_activation_event_monitors WHERE activation_id=?',
                    (operation,)).fetchone()
            if resumed is None and (already_bound or already_registered or
                    prestart_reference is None and any(item['phase'] != 'prepared' for item in reference['items'])):
                raise Conflict('original native activation supervisor cannot be replaced')
            requests = [controller.monitor_request(reference, item) for item in reference['items']
                        if item['spec']['kind'] == 'start']
            stream, processes = lifetime.enter_context(
                open_activation_stream(root, bus_inventory, requests, read_context=read_context))
            event_monitor = ActivationEventMonitor(
                journal, binary=binary, activation_reader=controller.driver.read,
                command_intent=controller.commands.inspect_intent,
                command_reader=controller.commands.inspect_completion,
                stream=stream, processes=processes, correlate=correlate,
                observe=NativeServiceObserver(installation, unit_reader=unit_reader.live,
                                              processes=processes, socket_reader=socket_reader),
                command_builder=planner)
            monitor.monitor = event_monitor
            lifetime.callback(setattr, monitor, 'monitor', None)
            references={}
            if resumed is not None:
                observer=NativeServiceObserver(installation,unit_reader=unit_reader.live,processes=processes,socket_reader=socket_reader)
                monitor.resume=resumed;monitor.resume_journal=journal;monitor.resume_observe=observer
                monitor.resume_verify=lambda record:processes.verify(record['invocation']['process_reference'],
                    record['request'],record['subscription'])
                for item in reference['items'][1:]:
                    if item['phase']!='confirmed':continue
                    record=resumed['monitors'][item['spec']['unit']]
                    processes.repin_confirmed(record['invocation']['process_reference'],record['request'],
                        record['subscription'],record['proof']['service']['process'])
                    stream.resume_confirmed(record['request'],record['invocation'])
                    monitor.read_original(record['reference'],record['request'])
                    references[item['spec']['unit']]=record['reference']
                if not resumed['tail_retired']:retire_unstarted_tail(controller,resume_reference,resumed)
                # Completed births keep their exact journal records and monitor
                # references; only the never-started tail gets fresh subscriptions.
                monitor.resume=dict(resumed,monitors={u:r for u,r in resumed['monitors'].items() if r['proof'] is not None})
            references.update({request['spec']['unit']: event_monitor.register(
                request, stream.subscription(request['spec']['unit'])) for request in requests
                if resumed is None or resumed['monitors'][request['spec']['unit']]['proof'] is None})
            controller.bind_monitors(references, after_reload=prestart_reference is not None,
                after_confirmed=resumed is not None)
            if prestart_reference is not None:
                reference=deepcopy(prestart_reference)
                controller.recover_original(reference)
            if resume_reference is not None:
                reference=deepcopy(resume_reference)
        yield controller, reference
