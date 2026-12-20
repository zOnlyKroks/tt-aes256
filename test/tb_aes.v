`timescale 1ns/1ps

module tb_aes;
    reg        clk = 0, rst_n = 0;
    reg  [7:0] ui_in = 0;
    reg  [7:0] uio_in = 0;
    wire [7:0] uo_out, uio_out, uio_oe;

    tt_um_aes256 dut (.ui_in(ui_in), .uo_out(uo_out), .uio_in(uio_in),
                      .uio_out(uio_out), .uio_oe(uio_oe), .ena(1'b1),
                      .clk(clk), .rst_n(rst_n));

    always #10 clk = ~clk;

    wire busy = uio_out[5];
    wire done = uio_out[6];

    integer errors = 0, cycles;

    task pulse(input integer bit_no, input [7:0] d);
        begin
            ui_in = d;
            uio_in[bit_no] = 1;
            @(posedge clk); @(posedge clk);
            uio_in[bit_no] = 0;
            @(posedge clk);
        end
    endtask

    task load_key(input [255:0] k);
        integer i;
        begin
            for (i = 0; i < 32; i = i + 1) pulse(0, k[255 - 8*i -: 8]);
        end
    endtask

    task load_data(input [127:0] d);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1) pulse(1, d[127 - 8*i -: 8]);
        end
    endtask

    task run(input dec);
        begin
            uio_in[3] = dec;
            cycles = 0;
            uio_in[2] = 1;
            @(posedge clk); @(posedge clk);
            uio_in[2] = 0;
            while (busy || !done) begin
                @(posedge clk);
                cycles = cycles + 1;
                if (cycles > 5000) begin
                    $display("timeout");
                    $finish;
                end
            end
        end
    endtask

    task read_data(output [127:0] d);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1) begin
                d[127 - 8*i -: 8] = uo_out;
                pulse(4, 8'h00);
            end
        end
    endtask

    task check(input [127:0] got, input [127:0] want, input [255:0] tag);
        begin
            if (got !== want) begin
                errors = errors + 1;
                $display("FAIL %0s got %h want %h", tag, got, want);
            end
        end
    endtask

    reg [255:0] key;
    reg [127:0] pt, ct, got;
    reg [511:0] line;
    integer fd, n, r, enc_cycles, dec_cycles;
    reg [8*70-1:0] dummy;

    initial begin
        repeat (4) @(posedge clk);
        rst_n = 1;
        repeat (2) @(posedge clk);

        fd = $fopen("test/vectors.txt", "r");
        n = 0;
        while (!$feof(fd)) begin
            r = $fscanf(fd, "%h %h %h\n", key, pt, ct);
            if (r == 3) begin
                load_key(key);

                // encrypt
                load_data(pt);
                run(0);
                enc_cycles = cycles;
                read_data(got);
                check(got, ct, "enc");

                // decrypt right after encrypt: key sits at the far end
                load_data(ct);
                run(1);
                dec_cycles = cycles;
                read_data(got);
                check(got, pt, "dec");

                // decrypt again: key now back at the start
                load_data(ct);
                run(1);
                read_data(got);
                check(got, pt, "dec2");

                // and encrypt once more
                load_data(pt);
                run(0);
                read_data(got);
                check(got, ct, "enc2");

                n = n + 1;
            end
        end
        $display("%0d vectors, %0d errors, enc %0d cycles, dec %0d cycles", n, errors, enc_cycles, dec_cycles);
        $finish;
    end
endmodule
