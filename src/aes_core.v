// AES-256 encrypt/decrypt core, sized for a single Tiny Tapeout tile.
//
// State is 16 bytes, key is two 128-bit halves (ka = even round keys,
// kb = odd round keys). Everything runs through one shared S-box.
// The key schedule is stepped in place, forwards or backwards, so the
// key stays loaded between blocks.
//
// Byte i of the state / key is word i/4, lane i%4 (column-major, same
// order as the bytes on the wire in FIPS-197).

module aes_core (
    input  wire       clk,
    input  wire       rst_n,
    input  wire [7:0] din,
    input  wire       key_wr,    // next key byte (32 bytes, wraps)
    input  wire       data_wr,   // next data byte (16 bytes, wraps)
    input  wire       start,
    input  wire       decrypt,   // sampled with start
    input  wire       rd_next,   // advance the output byte
    output wire [7:0] dout,
    output wire       busy,
    output wire       done
);

    localparam IDLE = 2'd0, KEYUP = 2'd1, SUB = 2'd2, MC = 2'd3;

    reg [127:0] st, ka, kb;
    reg [31:0]  g;
    reg [7:0]   t;
    reg [7:0]   rc;
    reg [3:0]   kidx, rnd;
    reg [4:0]   kcnt;
    reg [3:0]   dcnt, optr;
    reg [1:0]   main;
    reg         dec, walk, ini, kinv, done_r;
    reg [2:0]   step, ks;
    reg [1:0]   row, wc;
    reg [3:0]   edge_q;

    // rising edge detect on the host strobes
    wire kwe = key_wr  & ~edge_q[0];
    wire dwe = data_wr & ~edge_q[1];
    wire swe = start   & ~edge_q[2];
    wire rwe = rd_next & ~edge_q[3];

    wire idle = (main == IDLE);

    // ---------------------------------------------------------------
    // key update bookkeeping
    // ---------------------------------------------------------------
    wire kt_a    = kinv ? ~kidx[0] : kidx[0];   // update targets ka
    wire [7:0] rcon_use = kinv ? {1'b0, rc[7:1]} : rc;

    // ---------------------------------------------------------------
    // SUB phase: ShiftRows folded into the S-box pass, row by row
    // ---------------------------------------------------------------
    wire [1:0] kk = dec ? (2'd0 - row) : row;   // left rotate amount of this row

    reg [1:0] s_rd, s_wr;
    reg       s_we, s_useT, s_tld, s_last;
    always @* begin
        s_rd = 0; s_wr = 0; s_we = 0; s_useT = 0; s_tld = 0; s_last = 0;
        case (kk)
        2'd0: begin
            s_rd = step[1:0]; s_wr = step[1:0]; s_we = 1; s_last = (step == 3);
        end
        2'd1: begin
            s_last = (step == 4);
            case (step)
            3'd0: begin s_rd = 0; s_tld = 1; end
            3'd1: begin s_rd = 1; s_wr = 0; s_we = 1; end
            3'd2: begin s_rd = 2; s_wr = 1; s_we = 1; end
            3'd3: begin s_rd = 3; s_wr = 2; s_we = 1; end
            default: begin s_wr = 3; s_we = 1; s_useT = 1; end
            endcase
        end
        2'd3: begin
            s_last = (step == 4);
            case (step)
            3'd0: begin s_rd = 3; s_tld = 1; end
            3'd1: begin s_rd = 2; s_wr = 3; s_we = 1; end
            3'd2: begin s_rd = 1; s_wr = 2; s_we = 1; end
            3'd3: begin s_rd = 0; s_wr = 1; s_we = 1; end
            default: begin s_wr = 0; s_we = 1; s_useT = 1; end
            endcase
        end
        default: begin
            s_last = (step == 5);
            case (step)
            3'd0: begin s_rd = 0; s_tld = 1; end
            3'd1: begin s_rd = 2; s_wr = 0; s_we = 1; end
            3'd2: begin s_wr = 2; s_we = 1; s_useT = 1; end
            3'd3: begin s_rd = 1; s_tld = 1; end
            3'd4: begin s_rd = 3; s_wr = 1; s_we = 1; end
            default: begin s_wr = 3; s_we = 1; s_useT = 1; end
            endcase
        end
        endcase
    end

    // ---------------------------------------------------------------
    // read muxes
    // ---------------------------------------------------------------
    wire in_keyup = (main == KEYUP);
    wire in_sub   = (main == SUB);
    wire in_mc    = (main == MC);
    wire ksub     = in_keyup & ~ks[2];
    wire kchain   = in_keyup &  ks[2];

    // state word
    wire [1:0] sw_idx = in_sub ? s_rd : in_mc ? wc : optr[3:2];
    wire [31:0] stw = st[32*sw_idx +: 32];

    // key word
    wire        kw_a   = in_mc ? ~rnd[0] : ksub ? ~kt_a : kt_a;
    wire [1:0]  kw_idx = in_mc ? wc : ksub ? 2'd3 : ks[1:0];
    wire [31:0] kw     = kw_a ? ka[32*kw_idx +: 32] : kb[32*kw_idx +: 32];

    // byte feeding the S-box (and the output port when idle)
    wire [1:0]  rot_l  = kt_a ? ks[1:0] + 2'd1 : ks[1:0];
    wire [1:0]  lane   = in_sub ? row : in_keyup ? rot_l : optr[1:0];
    wire [31:0] rword  = in_keyup ? kw : stw;
    wire [7:0]  rbyte  = rword[8*lane +: 8];
    assign dout = rbyte;

    wire [7:0] sb;
    aes_sbox sbox (.a(rbyte), .inv(in_sub & dec), .y(sb));

    // ---------------------------------------------------------------
    // key chain
    // ---------------------------------------------------------------
    wire [7:0]  sb_rc   = sb ^ ((ks[1:0] == 2'd0 && kt_a) ? rcon_use : 8'h00);
    wire [31:0] newword = kw ^ g;

    // ---------------------------------------------------------------
    // MixColumns / InvMixColumns / AddRoundKey on one column
    // ---------------------------------------------------------------
    function [7:0] xt(input [7:0] a);
        xt = {a[6:0], 1'b0} ^ (a[7] ? 8'h1b : 8'h00);
    endfunction

    wire final_rnd = dec ? (rnd == 4'd0) : (rnd == 4'd14);
    wire mc_en     = ~ini & ~final_rnd;

    wire [31:0] x1 = dec ? (stw ^ kw) : stw;
    wire [7:0] a0 = x1[7:0],   a1 = x1[15:8], a2 = x1[23:16], a3 = x1[31:24];
    wire [7:0] pu = xt(xt(a0 ^ a2));
    wire [7:0] pv = xt(xt(a1 ^ a3));
    wire [31:0] pre = (dec & mc_en) ? {a3 ^ pv, a2 ^ pu, a1 ^ pv, a0 ^ pu} : x1;

    wire [7:0] c0 = pre[7:0],   c1 = pre[15:8], c2 = pre[23:16], c3 = pre[31:24];
    wire [7:0] ct = c0 ^ c1 ^ c2 ^ c3;
    wire [31:0] mix = {c3 ^ ct ^ xt(c3 ^ c0), c2 ^ ct ^ xt(c2 ^ c3),
                       c1 ^ ct ^ xt(c1 ^ c2), c0 ^ ct ^ xt(c0 ^ c1)};
    wire [31:0] mcm = mc_en ? mix : pre;
    wire [31:0] y   = dec ? mcm : (mcm ^ kw);

    // ---------------------------------------------------------------
    // register writes
    // ---------------------------------------------------------------
    wire [7:0] wb = idle ? din : (s_useT ? t : sb);

    genvar i;
    generate
        for (i = 0; i < 16; i = i + 1) begin : g_bytes
            localparam W = i / 4, L = i % 4;

            wire st_we = (in_mc  && wc == W)
                       | (in_sub && s_we && s_wr == W && row == L)
                       | (idle && dwe && dcnt == i);
            wire [7:0] st_d = in_mc ? y[8*L +: 8] : wb;
            always @(posedge clk) if (st_we) st[8*i +: 8] <= st_d;

            wire ka_we = (kchain && kt_a  && ks[1:0] == W)
                       | (idle && kwe && kcnt == i);
            wire kb_we = (kchain && !kt_a && ks[1:0] == W)
                       | (idle && kwe && kcnt == 16 + i);
            wire [7:0] k_d = in_keyup ? newword[8*L +: 8] : din;
            always @(posedge clk) begin
                if (ka_we) ka[8*i +: 8] <= k_d;
                if (kb_we) kb[8*i +: 8] <= k_d;
            end
        end
    endgenerate

    always @(posedge clk) begin
        if (in_sub && s_tld) t <= sb;
        if (in_keyup) g <= ks[2] ? (kinv ? kw : newword) : {sb_rc, g[31:8]};
    end

    // ---------------------------------------------------------------
    // control
    // ---------------------------------------------------------------
    wire [3:0] kidx_n = kinv ? kidx - 4'd1 : kidx + 4'd1;

    task begin_rounds(input d);
        begin
            ini  <= 1'b1;
            rnd  <= d ? 4'd14 : 4'd0;
            main <= MC;
            wc   <= 2'd0;
        end
    endtask

    always @(posedge clk) begin
        if (!rst_n) begin
            main   <= IDLE;
            edge_q <= 4'b1111;
            kidx   <= 4'd1;
            rc     <= 8'h01;
            kcnt   <= 5'd0;
            dcnt   <= 4'd0;
            optr   <= 4'd0;
            done_r <= 1'b0;
            dec    <= 1'b0;
            walk   <= 1'b0;
            ini    <= 1'b0;
            kinv   <= 1'b0;
            step   <= 3'd0;
            ks     <= 3'd0;
            row    <= 2'd0;
            wc     <= 2'd0;
            rnd    <= 4'd0;
        end else begin
            edge_q <= {rd_next, start, data_wr, key_wr};

            case (main)
            IDLE: begin
                if (kwe) begin
                    kcnt <= kcnt + 5'd1;
                    kidx <= 4'd1;
                    rc   <= 8'h01;
                end
                if (dwe) begin
                    dcnt   <= dcnt + 4'd1;
                    done_r <= 1'b0;
                    optr   <= 4'd0;
                end
                if (rwe) optr <= optr + 4'd1;
                if (swe) begin
                    dec    <= decrypt;
                    done_r <= 1'b0;
                    optr   <= 4'd0;
                    ks     <= 3'd0;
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
                ks <= ks + 3'd1;
                if (ks == 3'd7) begin
                    ks   <= 3'd0;
                    kidx <= kidx_n;
                    if (kt_a) rc <= kinv ? {1'b0, rc[7:1]} : {rc[6:0], 1'b0};
                    if (walk) begin
                        if (kinv ? (kidx_n == 4'd1) : (kidx_n == 4'd14)) begin
                            walk <= 1'b0;
                            begin_rounds(dec);
                        end
                    end else begin
                        main <= SUB;
                        row  <= 2'd0;
                        step <= 3'd0;
                    end
                end
            end

            SUB: begin
                if (s_last) begin
                    step <= 3'd0;
                    row  <= row + 2'd1;
                    if (row == 2'd3) begin
                        main <= MC;
                        wc   <= 2'd0;
                    end
                end else begin
                    step <= step + 3'd1;
                end
            end

            MC: begin
                wc <= wc + 2'd1;
                if (wc == 2'd3) begin
                    if (ini) begin
                        ini  <= 1'b0;
                        rnd  <= dec ? 4'd13 : 4'd1;
                        main <= SUB;
                        row  <= 2'd0;
                        step <= 3'd0;
                    end else if (final_rnd) begin
                        main   <= IDLE;
                        done_r <= 1'b1;
                        optr   <= 4'd0;
                    end else begin
                        rnd  <= dec ? rnd - 4'd1 : rnd + 4'd1;
                        kinv <= dec;
                        ks   <= 3'd0;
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
