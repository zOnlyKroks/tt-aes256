`default_nettype none

// Pin map
//   ui_in[7:0]   data byte in
//   uo_out[7:0]  data byte out (state byte at the read pointer)
//   uio[0] in    key_wr    rising edge: take ui_in as next key byte
//   uio[1] in    data_wr   rising edge: take ui_in as next data byte
//   uio[2] in    start     rising edge: run, uio[3] picks decrypt
//   uio[3] in    decrypt
//   uio[4] in    rd_next   rising edge: advance to the next output byte
//   uio[5] out   busy
//   uio[6] out   done
//   uio[7] in    auto_start  high: auto-run buffered blocks, one block queued

module tt_um_aes256 (
    input  wire [7:0] ui_in,
    output wire [7:0] uo_out,
    input  wire [7:0] uio_in,
    output wire [7:0] uio_out,
    output wire [7:0] uio_oe,
    input  wire       ena,
    input  wire       clk,
    input  wire       rst_n
);

    wire busy, done;

    aes_core core (
        .clk     (clk),
        .rst_n   (rst_n),
        .din     (ui_in),
        .key_wr  (uio_in[0]),
        .data_wr (uio_in[1]),
        .start   (uio_in[2]),
        .decrypt (uio_in[3]),
        .auto_start (uio_in[7]),
        .rd_next (uio_in[4]),
        .dout    (uo_out),
        .busy    (busy),
        .done    (done)
    );

    assign uio_out = {1'b0, done, busy, 5'b0};
    assign uio_oe  = 8'b0110_0000;

    wire _unused = &{ena, uio_in[6:5], 1'b0};

endmodule
