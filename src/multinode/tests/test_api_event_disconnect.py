"""An idle events subscriber must not hold ordinary API shutdown open."""
import asyncio

from dnlab_multinode import api


class Socket:
    def __init__(self):
        self.incoming = asyncio.Queue()
        self.accepted = asyncio.Event()
        self.sent = asyncio.Queue()

    async def accept(self):
        self.accepted.set()

    async def receive(self):
        return await self.incoming.get()

    async def send_json(self, event):
        await self.sent.put(event)


def test_idle_disconnect_releases_subscriber_without_waiting_for_another_event():
    async def run():
        ws = Socket()
        task = asyncio.create_task(api.events_ws(ws, 'idle-test'))
        await ws.accepted.wait()
        await ws.incoming.put({'type': 'websocket.disconnect'})
        await asyncio.wait_for(task, 1)
        assert not api._subscribers['idle-test']
        assert not [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    asyncio.run(run())


def test_replay_and_new_events_are_preserved_before_disconnect():
    async def run():
        topic = 'delivery-test'
        original = {'phase': 'original'}
        api._events[topic].append(original)
        ws = Socket()
        task = asyncio.create_task(api.events_ws(ws, topic))
        assert await asyncio.wait_for(ws.sent.get(), 1) == original
        _, queue = next(iter(api._subscribers[topic]))
        live = {'phase': 'live'}
        await queue.put(live)
        assert await asyncio.wait_for(ws.sent.get(), 1) == live
        await ws.incoming.put({'type': 'websocket.disconnect'})
        await asyncio.wait_for(task, 1)
        assert not api._subscribers[topic]
    asyncio.run(run())


def test_cancelled_subscriber_releases_its_pending_queue_reader():
    async def run():
        ws = Socket()
        task = asyncio.create_task(api.events_ws(ws, 'cancel-test'))
        await ws.accepted.wait()
        task.cancel()
        await asyncio.wait_for(task, 1)
        assert not api._subscribers['cancel-test']
        assert not [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    asyncio.run(run())
