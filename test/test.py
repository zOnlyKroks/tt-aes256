import os

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, RisingEdge

KEY_WR, DATA_WR, START, DECRYPT, RD_NEXT, AUTO_START = 1, 2, 4, 8, 16, 128


async def strobe(dut, bit, value=0, level=0):
    # level: static control bits (decrypt) held while the strobe pulses
    dut.ui_in.value = value
    dut.uio_in.value = level | bit
    await ClockCycles(dut.clk, 2)
    dut.uio_in.value = level
    await ClockCycles(dut.clk, 1)


async def run(dut, data, decrypt):
    for b in data:
        await strobe(dut, DATA_WR, b)
    await strobe(dut, START, level=DECRYPT if decrypt else 0)
    for _ in range(5000):
        await RisingEdge(dut.clk)
        if (dut.uio_out.value.to_unsigned() >> 6) & 1:
            break
    else:
        raise AssertionError("timeout")
    out = bytearray()
    for _ in range(16):
        out.append(dut.uo_out.value.to_unsigned())
        await strobe(dut, RD_NEXT)
    return bytes(out)


async def run_auto(dut, data, decrypt):
    level = AUTO_START | (DECRYPT if decrypt else 0)
    for b in data:
        await strobe(dut, DATA_WR, b, level=level)
    for _ in range(5000):
        await RisingEdge(dut.clk)
        if (dut.uio_out.value.to_unsigned() >> 6) & 1:
            break
    else:
        raise AssertionError("timeout")
    out = bytearray()
    for _ in range(16):
        out.append(dut.uo_out.value.to_unsigned())
        await strobe(dut, RD_NEXT, level=level)
    return bytes(out)


async def wait_done(dut):
    for _ in range(5000):
        await RisingEdge(dut.clk)
        if (dut.uio_out.value.to_unsigned() >> 6) & 1:
            return
    raise AssertionError("timeout")


async def read_block(dut, level=0):
    out = bytearray()
    for _ in range(16):
        out.append(dut.uo_out.value.to_unsigned())
        await strobe(dut, RD_NEXT, level=level)
    return bytes(out)


@cocotb.test()
async def test_double_buffer(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 10)
    dut.rst_n.value = 1
    await ClockCycles(dut.clk, 2)

    path = os.path.join(os.path.dirname(__file__), "vectors.txt")
    with open(path) as f:
        k, p, c = [l.split() for l in f if l.strip()][0]
    key, pt, ct = bytes.fromhex(k), bytes.fromhex(p), bytes.fromhex(c)
    for b in key:
        await strobe(dut, KEY_WR, b)

    level = AUTO_START
    # Send block 1 (auto-starts), then queue block 2 while block 1 is busy.
    for b in pt:
        await strobe(dut, DATA_WR, b, level=level)
    for b in pt:
        await strobe(dut, DATA_WR, b, level=level)

    await wait_done(dut)
    assert await read_block(dut, level=level) == ct   # auto-starts queued block 2
    await wait_done(dut)
    assert await read_block(dut, level=level) == ct


@cocotb.test()
async def test_auto_stream(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 10)
    dut.rst_n.value = 1
    await ClockCycles(dut.clk, 2)

    path = os.path.join(os.path.dirname(__file__), "vectors.txt")
    with open(path) as f:
        vecs = [l.split() for l in f if l.strip()][:2]

    for k, p, c in vecs:
        key, pt, ct = bytes.fromhex(k), bytes.fromhex(p), bytes.fromhex(c)
        for b in key:
            await strobe(dut, KEY_WR, b)
        assert await run_auto(dut, pt, False) == ct
        assert await run_auto(dut, ct, True) == pt
        assert await run_auto(dut, pt, False) == ct


@cocotb.test()
async def test_vectors(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 10)
    dut.rst_n.value = 1
    await ClockCycles(dut.clk, 2)

    path = os.path.join(os.path.dirname(__file__), "vectors.txt")
    with open(path) as f:
        vecs = [l.split() for l in f if l.strip()][:6]

    for k, p, c in vecs:
        key, pt, ct = bytes.fromhex(k), bytes.fromhex(p), bytes.fromhex(c)
        for b in key:
            await strobe(dut, KEY_WR, b)
        assert await run(dut, pt, False) == ct
        assert await run(dut, ct, True) == pt
        assert await run(dut, ct, True) == pt
        assert await run(dut, pt, False) == ct
