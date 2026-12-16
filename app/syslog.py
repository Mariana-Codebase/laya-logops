"""UDP syslog listeners, one port per source (configure each device to send to its port)."""

import asyncio
import logging

log = logging.getLogger("logops.syslog")


class _Proto(asyncio.DatagramProtocol):
    def __init__(self, pipeline, source):
        self.pipeline, self.source = pipeline, source

    def datagram_received(self, data, addr):
        for line in data.decode("utf-8", "replace").splitlines():
            if line.strip():
                self.pipeline.ingest(self.source, line)


async def start_listeners(pipeline, ports: dict) -> list:
    loop = asyncio.get_running_loop()
    transports = []
    for source, port in ports.items():
        try:
            t, _ = await loop.create_datagram_endpoint(lambda s=source: _Proto(pipeline, s),
                                                       local_addr=("0.0.0.0", port))
            transports.append(t)
            log.info("syslog %s listening on udp/%d", source, port)
        except OSError as exc:
            log.warning("syslog %s could not bind udp/%d: %s", source, port, exc)
    return transports
