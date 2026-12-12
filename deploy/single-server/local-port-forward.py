"""Expose the host-network API to Windows clients using a local port."""

import asyncio
import socket


def docker_gateway():
    with open("/proc/net/route", encoding="ascii") as routes:
        for line in routes:
            fields = line.split()
            if fields[1] == "00000000":
                return socket.inet_ntoa(bytes.fromhex(fields[2])[::-1])
    raise RuntimeError("Docker bridge default route not found")


API_HOST = docker_gateway()


async def forward_bytes(source, destination):
    while data := await source.read(65536):
        destination.write(data)
        await destination.drain()
    destination.write_eof()


async def forward(reader, writer):
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(API_HOST, 8000)
        try:
            async with asyncio.TaskGroup() as streams:
                streams.create_task(forward_bytes(reader, upstream_writer))
                streams.create_task(forward_bytes(upstream_reader, writer))
        finally:
            upstream_writer.close()
            await upstream_writer.wait_closed()
    finally:
        writer.close()
        await writer.wait_closed()


async def main():
    async with await asyncio.start_server(forward, "0.0.0.0", 18010) as server:
        await server.serve_forever()


asyncio.run(main())
