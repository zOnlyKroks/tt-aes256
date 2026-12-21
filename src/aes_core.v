// AES-256 encrypt/decrypt core, byte-serial for Tiny Tapeout.
//
// Storage is a set of small rotating byte rings:
//   * two 128-bit state banks (four 4-byte row rings each) for double buffering
//   * four 4-byte rings for each 128-bit half of the key schedule
// The inactive state bank can receive the next block while the active bank is
// processing or has an unread result waiting.  Rows can be rotated
// independently, so ShiftRows is just extra rotations.  One S-box is shared.
//
// Byte order is column-major: ring byte 0 is column 0, byte 3 is column 3.

module aes_core (
    input  wire       clk,
    input  wire       rst_n,
    input  wire [7:0] din,
    input  wire       key_wr,    // next key byte (32 bytes, wraps)
    input  wire       data_wr,   // next data byte (16 bytes, wraps)
    input  wire       start,
    input  wire       decrypt,   // sampled with start
    input  wire       auto_start,// start automatically after a block arrives
    input  wire       rd_next,   // advance the output byte
    output wire [7:0] dout,
    output wire       busy,
    output wire       done
);

    localparam IDLE = 2'd0, KEYUP = 2'd1, SUB = 2'd2, MC = 2'd3;

    // rotating storage: active/output bank A and input/queued bank B
    reg [31:0] st0a, st1a, st2a, st3a;
    reg [31:0] st0b, st1b, st2b, st3b;
    reg [31:0] ka0, ka1, ka2, ka3;
    reg [31:0] kb0, kb1, kb2, kb3;
    reg [7:0]  prev;

    // control
    reg [3:0] kidx, rnd, dcnt, optr;
    reg [4:0] kcnt;
    reg [1:0] main, row;
    reg [3:0] cnt;
    reg [3:0] edge_q;
    reg       act;       // 0: bank A active, 1: bank B active
    reg       buf_full;  // inactive bank holds a complete loaded block
    reg       dec, walk, ini, kinv, done_r;

    // rising edge detect on the host strobes
    wire kwe = key_wr  & ~edge_q[0];
    wire dwe = data_wr & ~edge_q[1];
    wire swe = start   & ~edge_q[2];
    wire rwe = rd_next & ~edge_q[3];

    wire idle     = (main == IDLE);
    wire in_keyup = (main == KEYUP);
    wire in_sub   = (main == SUB);
    wire in_mc    = (main == MC);

    // done_r doubles as "an unread result is sitting in the active bank"
    wire auto_go  = auto_start & buf_full & ~done_r;
    wire start_go = swe | auto_go;
    wire rwe_ok   = rwe & idle & done_r;

    // ---------------------------------------------------------------
    // key update bookkeeping
    // ---------------------------------------------------------------
    wire kt_a    = kinv ? ~kidx[0] : kidx[0];   // update targets ka
    wire [3:0] kidx_n = kinv ? kidx - 4'd1 : kidx + 4'd1;

    wire [3:0] row_dec_k = 4'b0001 << kcnt[1:0];
    wire [3:0] lane_dec  = 4'b0001 << cnt[3:2];

    wire load_idle = idle & kwe;
    wire [3:0] ka_wsel = ({4{load_idle & ~kcnt[4]}} & row_dec_k)
                       | ({4{in_keyup &  kt_a}}    & lane_dec);
    wire [3:0] kb_wsel = ({4{load_idle &  kcnt[4]}} & row_dec_k)
                       | ({4{in_keyup & ~kt_a}}    & lane_dec);
    wire [3:0] ka_en = ka_wsel | {4{in_mc & ~rnd[0]}};
    wire [3:0] kb_en = kb_wsel | {4{in_mc &  rnd[0]}};

    // ---------------------------------------------------------------
    // key ring heads / tails and target/source selection
    // ---------------------------------------------------------------
    wire [7:0] ka_h0 = ka0[31:24], ka_h1 = ka1[31:24];
    wire [7:0] ka_h2 = ka2[31:24], ka_h3 = ka3[31:24];
    wire [7:0] kb_h0 = kb0[31:24], kb_h1 = kb1[31:24];
    wire [7:0] kb_h2 = kb2[31:24], kb_h3 = kb3[31:24];
    wire [7:0] ka_t0 = ka0[7:0],   ka_t1 = ka1[7:0];
    wire [7:0] ka_t2 = ka2[7:0],   ka_t3 = ka3[7:0];
    wire [7:0] kb_t0 = kb0[7:0],   kb_t1 = kb1[7:0];
    wire [7:0] kb_t2 = kb2[7:0],   kb_t3 = kb3[7:0];

    wire [1:0] lane = cnt[3:2];
    wire [1:0] src_lane = kt_a ? lane + 2'd1 : lane;

    reg [7:0] ka_hsel, kb_hsel, ka_tsel, kb_tsel, kb_tsrc;
    always @* begin
        case (lane)
        2'd0: begin ka_hsel = ka_h0; kb_hsel = kb_h0; ka_tsel = ka_t0; kb_tsel = kb_t0; end
        2'd1: begin ka_hsel = ka_h1; kb_hsel = kb_h1; ka_tsel = ka_t1; kb_tsel = kb_t1; end
        2'd2: begin ka_hsel = ka_h2; kb_hsel = kb_h2; ka_tsel = ka_t2; kb_tsel = kb_t2; end
        default: begin ka_hsel = ka_h3; kb_hsel = kb_h3; ka_tsel = ka_t3; kb_tsel = kb_t3; end
        endcase
        case (src_lane)
        2'd0: kb_tsrc = kb_t0;
        2'd1: kb_tsrc = kb_t1;
        2'd2: kb_tsrc = kb_t2;
        default: kb_tsrc = kb_t3;
        endcase
    end

    wire [7:0] tgt_head = kt_a ? ka_hsel : kb_hsel;
    wire [7:0] tgt_tail = kt_a ? ka_tsel : kb_tsel;
    wire [7:0] key_src  = kt_a ? kb_tsrc : ka_tsel;

    // ---------------------------------------------------------------
    // active state bank heads and selects
    // ---------------------------------------------------------------
    wire [7:0] st_h0 = act ? st0b[31:24] : st0a[31:24];
    wire [7:0] st_h1 = act ? st1b[31:24] : st1a[31:24];
    wire [7:0] st_h2 = act ? st2b[31:24] : st2a[31:24];
    wire [7:0] st_h3 = act ? st3b[31:24] : st3a[31:24];

    reg [7:0] st_hsel;
    always @* begin
        case (row)
        2'd0: st_hsel = st_h0;
        2'd1: st_hsel = st_h1;
        2'd2: st_hsel = st_h2;
        default: st_hsel = st_h3;
        endcase
    end

    // ---------------------------------------------------------------
    // S-box (shared by state SubBytes and key schedule SubWord)
    // ---------------------------------------------------------------
    wire [7:0] sbox_a   = in_sub ? st_hsel : key_src;
    wire       sbox_inv = in_sub & dec;
    wire [7:0] sb_y;
    aes_sbox sbox (.a(sbox_a), .inv(sbox_inv), .y(sb_y));

    // ---------------------------------------------------------------
    // round constant for the key schedule
    // ---------------------------------------------------------------
    wire [2:0] rcon_idx = kidx[3:1] - {2'b00, kinv};
    reg  [7:0] rcon_byte;
    always @* begin
        case (rcon_idx)
        3'd0: rcon_byte = 8'h01;
        3'd1: rcon_byte = 8'h02;
        3'd2: rcon_byte = 8'h04;
        3'd3: rcon_byte = 8'h08;
        3'd4: rcon_byte = 8'h10;
        3'd5: rcon_byte = 8'h20;
        3'd6: rcon_byte = 8'h40;
        default: rcon_byte = 8'h00;
        endcase
    end

    // ---------------------------------------------------------------
    // key ring update data
    // ---------------------------------------------------------------
    wire [7:0] chain_byte = (cnt[1:0] == 2'd0) ? sb_y : (kinv ? prev : tgt_tail);
    wire [7:0] rcon_x = (kt_a && cnt[1:0] == 2'd0 && lane == 2'd0) ? rcon_byte : 8'h00;
    wire [7:0] knew = tgt_head ^ chain_byte ^ rcon_x;

    wire [7:0] kwrite = in_keyup ? knew : din;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ka0 <= 32'd0; ka1 <= 32'd0; ka2 <= 32'd0; ka3 <= 32'd0;
            kb0 <= 32'd0; kb1 <= 32'd0; kb2 <= 32'd0; kb3 <= 32'd0;
        end else begin
            if (ka_en[0]) ka0 <= {ka0[23:0], ka_wsel[0] ? kwrite : ka_h0};
            if (ka_en[1]) ka1 <= {ka1[23:0], ka_wsel[1] ? kwrite : ka_h1};
            if (ka_en[2]) ka2 <= {ka2[23:0], ka_wsel[2] ? kwrite : ka_h2};
            if (ka_en[3]) ka3 <= {ka3[23:0], ka_wsel[3] ? kwrite : ka_h3};
            if (kb_en[0]) kb0 <= {kb0[23:0], kb_wsel[0] ? kwrite : kb_h0};
            if (kb_en[1]) kb1 <= {kb1[23:0], kb_wsel[1] ? kwrite : kb_h1};
            if (kb_en[2]) kb2 <= {kb2[23:0], kb_wsel[2] ? kwrite : kb_h2};
            if (kb_en[3]) kb3 <= {kb3[23:0], kb_wsel[3] ? kwrite : kb_h3};
        end
    end

    // previous target head byte (used by the inverse key walk)
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) prev <= 8'd0;
        else        prev <= tgt_head;
    end

    // ---------------------------------------------------------------
    // MixColumns / InvMixColumns / AddRoundKey on one column
    // ---------------------------------------------------------------
    function [7:0] xt(input [7:0] a);
        xt = {a[6:0], 1'b0} ^ (a[7] ? 8'h1b : 8'h00);
    endfunction

    wire [31:0] stw = {st_h3, st_h2, st_h1, st_h0};
    wire [31:0] kw  = rnd[0] ? {kb_h3, kb_h2, kb_h1, kb_h0}
                             : {ka_h3, ka_h2, ka_h1, ka_h0};

    wire final_rnd = dec ? (rnd == 4'd0) : (rnd == 4'd14);
    wire mc_en     = ~ini & ~final_rnd;

    wire [31:0] x1 = dec ? (stw ^ kw) : stw;
    wire [7:0] a0 = x1[7:0],   a1 = x1[15:8], a2 = x1[23:16], a3 = x1[31:24];
    wire [7:0] pu = xt(xt(a0 ^ a2));
    wire [7:0] pv = xt(xt(a1 ^ a3));
    wire [31:0] pre = (dec & mc_en) ? {a3 ^ pv, a2 ^ pu, a1 ^ pv, a0 ^ pu} : x1;

    wire [7:0] c0 = pre[7:0], c1 = pre[15:8], c2 = pre[23:16], c3 = pre[31:24];
    wire [7:0] ct = c0 ^ c1 ^ c2 ^ c3;
    wire [31:0] mix = {c3 ^ ct ^ xt(c3 ^ c0), c2 ^ ct ^ xt(c2 ^ c3),
                       c1 ^ ct ^ xt(c1 ^ c2), c0 ^ ct ^ xt(c0 ^ c1)};
    wire [31:0] mcm = mc_en ? mix : pre;
    wire [31:0] col_y = dec ? mcm : (mcm ^ kw);

    wire [7:0] mc_y0 = col_y[7:0],  mc_y1 = col_y[15:8];
    wire [7:0] mc_y2 = col_y[23:16], mc_y3 = col_y[31:24];

    // ---------------------------------------------------------------
    // state bank update
    // ---------------------------------------------------------------
    wire [3:0] load_row_bits = 4'b0001 << dcnt[1:0];
    wire load_en = dwe & ~buf_full;
    wire [3:0] ld_a = {4{load_en &  act}} & load_row_bits;
    wire [3:0] ld_b = {4{load_en & ~act}} & load_row_bits;

    wire [3:0] st_rw  = {4{rwe_ok & (optr[1:0] == 2'd3)}};
    wire [3:0] st_sub = {4{in_sub}} & (4'b0001 << row);
    wire [3:0] st_subw = {4{in_sub & ~cnt[2]}} & (4'b0001 << row);
    wire [3:0] st_en  = st_rw | st_sub | {4{in_mc}};

    wire [7:0] st_in0 = in_mc ? mc_y0 : (st_subw[0] ? sb_y : st_h0);
    wire [7:0] st_in1 = in_mc ? mc_y1 : (st_subw[1] ? sb_y : st_h1);
    wire [7:0] st_in2 = in_mc ? mc_y2 : (st_subw[2] ? sb_y : st_h2);
    wire [7:0] st_in3 = in_mc ? mc_y3 : (st_subw[3] ? sb_y : st_h3);

    wire [3:0] en_a = act ? ld_a : st_en;
    wire [3:0] en_b = act ? st_en : ld_b;

    wire [7:0] a_in0 = act ? din : st_in0;
    wire [7:0] a_in1 = act ? din : st_in1;
    wire [7:0] a_in2 = act ? din : st_in2;
    wire [7:0] a_in3 = act ? din : st_in3;
    wire [7:0] b_in0 = act ? st_in0 : din;
    wire [7:0] b_in1 = act ? st_in1 : din;
    wire [7:0] b_in2 = act ? st_in2 : din;
    wire [7:0] b_in3 = act ? st_in3 : din;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st0a <= 32'd0; st1a <= 32'd0; st2a <= 32'd0; st3a <= 32'd0;
            st0b <= 32'd0; st1b <= 32'd0; st2b <= 32'd0; st3b <= 32'd0;
        end else begin
            if (en_a[0]) st0a <= {st0a[23:0], a_in0};
            if (en_a[1]) st1a <= {st1a[23:0], a_in1};
            if (en_a[2]) st2a <= {st2a[23:0], a_in2};
            if (en_a[3]) st3a <= {st3a[23:0], a_in3};
            if (en_b[0]) st0b <= {st0b[23:0], b_in0};
            if (en_b[1]) st1b <= {st1b[23:0], b_in1};
            if (en_b[2]) st2b <= {st2b[23:0], b_in2};
            if (en_b[3]) st3b <= {st3b[23:0], b_in3};
        end
    end

    assign dout = (optr[1:0] == 2'd0) ? st_h0 :
                  (optr[1:0] == 2'd1) ? st_h1 :
                  (optr[1:0] == 2'd2) ? st_h2 : st_h3;

    // ---------------------------------------------------------------
    // control
    // ---------------------------------------------------------------
    wire [1:0] nrot = dec ? (2'd0 - row) : row;
    wire [2:0] sub_last_step = 3'd3 + {1'b0, nrot};

    task begin_rounds(input d);
        begin
            ini  <= 1'b1;
            rnd  <= d ? 4'd14 : 4'd0;
            main <= MC;
            cnt  <= 4'd0;
        end
    endtask

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            main     <= IDLE;
            edge_q   <= 4'b1111;
            kidx     <= 4'd1;
            kcnt     <= 5'd0;
            dcnt     <= 4'd0;
            optr     <= 4'd0;
            done_r   <= 1'b0;
            act      <= 1'b0;
            buf_full <= 1'b0;
            dec      <= 1'b0;
            walk     <= 1'b0;
            ini      <= 1'b0;
            kinv     <= 1'b0;
            row      <= 2'd0;
            cnt      <= 4'd0;
            rnd      <= 4'd0;
        end else begin
            edge_q <= {rd_next, start, data_wr, key_wr};

            // inactive bank accepts a byte whenever it is not already full
            if (dwe && !buf_full) begin
                dcnt <= dcnt + 4'd1;
                if (dcnt == 4'd15) buf_full <= 1'b1;
            end

            case (main)
            IDLE: begin
                if (kwe) begin
                    kcnt <= kcnt + 5'd1;
                    kidx <= 4'd1;
                end
                if (rwe_ok) begin
                    optr <= optr + 4'd1;
                    if (optr == 4'd15) done_r <= 1'b0;
                end
                if (start_go) begin
                    dec    <= decrypt;
                    done_r <= 1'b0;
                    optr   <= 4'd0;
                    if (buf_full) begin
                        act      <= ~act;
                        buf_full <= 1'b0;
                    end
                    if (decrypt && kidx == 4'd1) begin
                        walk <= 1'b1; kinv <= 1'b0; main <= KEYUP;
                    end else if (!decrypt && kidx == 4'd14) begin
                        walk <= 1'b1; kinv <= 1'b1; main <= KEYUP;
                    end else begin
                        walk <= 1'b0;
                        begin_rounds(decrypt);
                    end
                end
            end

            KEYUP: begin
                if (cnt == 4'd15) begin
                    cnt  <= 4'd0;
                    kidx <= kidx_n;
                    if (walk) begin
                        if (kinv ? (kidx_n == 4'd1) : (kidx_n == 4'd14)) begin
                            walk <= 1'b0;
                            begin_rounds(dec);
                        end
                    end else begin
                        main <= SUB;
                        row  <= 2'd0;
                        cnt  <= 4'd0;
                    end
                end else begin
                    cnt <= cnt + 4'd1;
                end
            end

            SUB: begin
                if (cnt[2:0] == sub_last_step) begin
                    cnt  <= 4'd0;
                    row  <= row + 2'd1;
                    if (row == 2'd3) begin
                        main <= MC;
                        cnt  <= 4'd0;
                    end
                end else begin
                    cnt <= cnt + 4'd1;
                end
            end

            MC: begin
                cnt <= cnt + 4'd1;
                if (cnt[1:0] == 2'd3) begin
                    if (ini) begin
                        ini  <= 1'b0;
                        rnd  <= dec ? 4'd13 : 4'd1;
                        main <= SUB;
                        row  <= 2'd0;
                        cnt  <= 4'd0;
                    end else if (final_rnd) begin
                        main   <= IDLE;
                        done_r <= 1'b1;
                        optr   <= 4'd0;
                        cnt    <= 4'd0;
                    end else begin
                        rnd  <= dec ? rnd - 4'd1 : rnd + 4'd1;
                        kinv <= dec;
                        cnt  <= 4'd0;
                        main <= KEYUP;
                    end
                end
            end
            endcase
        end
    end

    assign busy = ~idle;
    assign done = done_r;

endmodule
