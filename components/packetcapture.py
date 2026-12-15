import asyncio
import pyshark
import threading

class PacketCapture:
    def __init__(self, interface="eth0", output_file="captured.pcap"):
        self.interface = interface # the network interface on which to run the packet capture
        self.output_file = output_file
        self.packets = None # the pyshark handle
        self.thread = None # the thread to handle the packet capture
        self.is_running = False

    # Initializes and starts the thread
    def start(self):
        self.is_running = True
        self.thread = threading.Thread(target=self.start_capture, daemon=True)
        self.thread.start()

    # Configures and starts the packet capture itself
    def start_capture(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            self.packets = pyshark.LiveCapture(
                interface=self.interface,
                eventloop=loop,
                output_file=self.output_file,
            )
            self.packets.sniff() # capture all packets on the interface
        finally:
            self.is_running = False

    # Stops the packet capture and the thread
    async def stop(self):
        if self.packets:
            await self.packets.close() # close the packet capture before joining
        if self.thread:
            self.thread.join(timeout=2)
        self.is_running = False