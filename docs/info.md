## How it works

Byte-serial AES-256 encrypt/decrypt core. The key, state and intermediate data
are stored on-chip in small rotating byte rings, and every operation shares a
single compact S-box. The key schedule is updated in place, so the 256-bit key
only needs to be loaded once and can be reused for any number of blocks
(encrypt or decrypt, in any order).

There are two 128-bit state banks. One is active (processing or holding an
unread result) and the other can receive the next block while the active bank
is busy, so blocks can be queued one ahead for streaming.

The core takes 576 clock cycles per block (about 57.6 us at 10 MHz).

### Pinout / protocol

- `ui_in[7:0]`: shared input byte bus for key and block bytes.
- `uo_out[7:0]`: output byte at the current read pointer.
- `uio[0]` (`key_wr`): rising edge loads `ui_in` as the next key byte (32 bytes,
  standard AES-256 key order, wraps modulo 32).
- `uio[1]` (`data_wr`): rising edge loads `ui_in` as the next block byte
  (16 bytes, standard AES byte order, wraps modulo 16).
- `uio[2]` (`start`): rising edge starts a block operation.
- `uio[3]` (`decrypt`): sampled with `start`; 0 = encrypt, 1 = decrypt.
- `uio[4]` (`rd_next`): rising edge advances the output read pointer.
- `uio[5]` (`busy`): high while a block is being processed.
- `uio[6]` (`done`): high when the output block is ready; clears once all 16
  bytes have been read (or when a new block starts).
- `uio[7]` (`auto_start`): when high, a full 16-byte input block automatically
  starts when the core is ready, and the next queued block starts
  automatically after the previous output has been fully read. `uio[3]` is
  sampled as the encrypt/decrypt select when a block starts.

All strobes are synchronous rising-edge detectors. Leave a strobe low for at
least one clock edge before raising it again. After reset, load the key once.
For each block:

1. Write 16 bytes with `data_wr` (the 16th byte loads the inactive bank).
   In auto mode the block starts as soon as the core and previous output are
   free; in manual mode pulse `start`.
2. Wait for `done = 1` and `busy = 0`.
3. Read 16 bytes from `uo_out`, pulsing `rd_next` between bytes.

To stream a longer string, load block 0, then while it is busy load block 1
into the inactive bank. When block 0 finishes, read its 16 output bytes; the
queued block 1 starts automatically after the 16th `rd_next`. Repeat with
block 2, etc. The key does not need to be reloaded. (Pad the last chunk as
needed.)

## How to test

The test suite is in `test/`. With Icarus Verilog and cocotb installed:

```sh
cd test
make
python -m cocotb_tools.check_results results.xml
```

The tests cover standard AES-256 known-answer vectors, repeated
encrypt/decrypt operations with the same key, and the auto-start streaming
mode.

## External hardware

Any host that can drive `clk`/`rst_n` and the input pins and read the output
pins (for example an FPGA, microcontroller, or the Tiny Tapeout demo board)
can interface with the core. Hold `ena` high. `uio[5]` and `uio[6]` are
outputs (`uio_oe = 8'b0110_0000`); the remaining `uio` pins are inputs.
