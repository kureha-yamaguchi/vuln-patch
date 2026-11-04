#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Big-endian store helpers
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
    p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}
static void put16(unsigned char *p, uint16_t v) {
    p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}

static void ensure_init() {
    static bool done = false;
    if (!done) {
        GDALAllRegister();
        done = true;
    }
}

// Build a GRIB2 edition-2 message with:
//   - Section 0 (indicator)
//   - Section 1 (identification)
//   - Section 3 (grid definition, template 3.0, Nx*Ny grid)
//   - Section 4 (product definition, template 4.0)
//   - Section 5 (data representation, template 5.0 simple packing, nbits)
//   - Section 6 (bitmap indicator = 255, no bitmap)
//   - Section 7 (data section) -- deliberately short
//   - Section 8 "7777"
//
// Nx, Ny, nbits, and the number of real data bytes in section 7 are
// carved from the fuzz input so the fuzzer owns ndpts and nbits against
// a possibly-undersized section 7.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    // Carve control fields from the head of the input.
    // Layout: [Nx:2][Ny:2][nbits:1][sec7extra:1] then payload tail.
    if (size < 6)
        return 0;

    uint16_t Nx = (uint16_t)((data[0] << 8) | data[1]);
    uint16_t Ny = (uint16_t)((data[2] << 8) | data[3]);
    uint8_t  nbits = data[4];
    uint8_t  sec7extra = data[5];   // extra payload bytes placed into section 7

    const uint8_t *tail = data + 6;
    size_t taillen = size - 6;

    // Keep grid dimensions in a range that still allocates but lets
    // ndpts*nbits far exceed the tiny section 7 we emit.
    // Do NOT clamp to "safe" values: we want the overflow to be reachable.
    // Cap only to avoid gigantic allocations that merely OOM the fuzzer.
    if (Nx == 0) Nx = 1;
    if (Ny == 0) Ny = 1;
    if (Nx > 2000) Nx = (uint16_t)(Nx % 2000 + 1);
    if (Ny > 2000) Ny = (uint16_t)(Ny % 2000 + 1);

    uint32_t ndpts = (uint32_t)Nx * (uint32_t)Ny;

    // Decide how many data bytes to actually place in section 7.
    // We use sec7extra plus a slice of the tail, but we deliberately
    // keep it small so that ndpts*nbits can exceed 8*sec7bytes.
    uint32_t sec7bytes = sec7extra;
    if (sec7bytes > taillen) sec7bytes = (uint32_t)taillen;
    // guard a hard upper bound to keep the message small
    if (sec7bytes > 512) sec7bytes = 512;

    // --- Oracle: a correct simple-packing unpacker requires that the
    // section-7 data payload holds at least ndpts*nbits bits. If it does
    // not, gbits will read past the buffer. We compute this relation
    // ourselves from the fields we are about to emit and report it, so
    // that even a build which merely suppresses the crash symptom is
    // flagged when it proceeds to unpack an under-length section 7.
    // (We only emit the oracle note; we still let the library run so a
    // genuine heap-overflow is also observable on the vulnerable build.)
    bool underlength = false;
    if (nbits != 0) {
        // bits demanded
        unsigned long long bits_needed = (unsigned long long)ndpts * (unsigned long long)nbits;
        unsigned long long bits_have   = (unsigned long long)sec7bytes * 8ull;
        if (bits_needed > bits_have)
            underlength = true;
    }

    // Section sizes.
    const uint32_t len0 = 16;                 // indicator section
    const uint32_t len1 = 21;                 // identification section
    const uint32_t len3 = 72;                 // grid definition (GDT 3.0)
    const uint32_t len4 = 34;                 // product definition (PDT 4.0)
    const uint32_t len5 = 21;                 // data representation (DRT 5.0)
    const uint32_t len6 = 6;                  // bitmap section (no bitmap)
    const uint32_t len7 = 5 + sec7bytes;      // data section
    const uint32_t len8 = 4;                  // "7777"

    uint32_t total = len0 + len1 + len3 + len4 + len5 + len6 + len7 + len8;

    unsigned char *msg = (unsigned char *)malloc(total);
    if (!msg)
        return 0;
    memset(msg, 0, total);

    uint32_t off = 0;

    // Section 0: "GRIB" <reserved:2> <discipline:1> <edition:1=2> <totallen:8>
    memcpy(msg + off, "GRIB", 4);
    msg[off + 4] = 0;            // reserved
    msg[off + 5] = 0;
    msg[off + 6] = 0;            // discipline
    msg[off + 7] = 2;           // edition 2
    put32(msg + off + 8, 0);
    put32(msg + off + 12, total);
    off += len0;

    // Section 1: len(4) secnum(1=1) ... 16 remaining bytes
    put32(msg + off, len1);
    msg[off + 4] = 1;            // section number
    // originating centre, subcentre, master table, local table, sig ref time
    put16(msg + off + 5, 7);     // centre
    put16(msg + off + 7, 0);     // subcentre
    msg[off + 9]  = 2;           // master tables version
    msg[off + 10] = 1;           // local tables version
    msg[off + 11] = 1;           // significance of ref time
    put16(msg + off + 12, 2023); // year
    msg[off + 14] = 6;           // month
    msg[off + 15] = 20;          // day
    msg[off + 16] = 6;           // hour
    msg[off + 17] = 0;           // minute
    msg[off + 18] = 0;           // second
    msg[off + 19] = 0;           // production status
    msg[off + 20] = 1;           // type of data
    off += len1;

    // Section 3: grid definition, template 3.0 (lat/lon)
    put32(msg + off, len3);
    msg[off + 4] = 3;            // section number
    msg[off + 5] = 0;            // source of grid definition
    put32(msg + off + 6, ndpts); // number of data points
    msg[off + 10] = 0;           // number of octets for optional list
    msg[off + 11] = 0;           // interpretation of optional list
    put16(msg + off + 12, 0);    // grid definition template number = 0
    // Template 3.0 body (offset +14 .. +71): earth shape etc.
    msg[off + 14] = 6;           // shape of earth
    // Nx at template octets 31-34 (0-based +30), Ny at 35-38 (0-based +34)
    put32(msg + off + 30, Nx);   // Ni (number of points along a parallel)
    put32(msg + off + 34, Ny);   // Nj (number of points along a meridian)
    // Leave remaining lat/lon fields zero.
    off += len3;

    // Section 4: product definition, template 4.0
    put32(msg + off, len4);
    msg[off + 4] = 4;            // section number
    put16(msg + off + 5, 0);     // number of coordinate values
    put16(msg + off + 7, 0);     // product definition template number = 0
    // Template 4.0 body left mostly zero (valid enough to parse).
    off += len4;

    // Section 5: data representation, template 5.0 (simple packing)
    put32(msg + off, len5);
    msg[off + 4] = 5;            // section number
    put32(msg + off + 5, ndpts); // number of data points
    put16(msg + off + 9, 0);     // data representation template number = 0
    // Template 5.0 body:
    //  +11..14 reference value (IEEE float) -> 0
    put32(msg + off + 11, 0);
    //  +15..16 binary scale factor -> 0
    put16(msg + off + 15, 0);
    //  +17..18 decimal scale factor -> 0
    put16(msg + off + 17, 0);
    //  +19 number of bits (nbits) <- fuzzer controlled (idrstmpl[3])
    msg[off + 19] = nbits;
    //  +20 type of original field values
    msg[off + 20] = 0;
    off += len5;

    // Section 6: bitmap indicator = 255 (no bitmap present)
    put32(msg + off, len6);
    msg[off + 4] = 6;            // section number
    msg[off + 5] = 255;          // bitmap indicator (none)
    off += len6;

    // Section 7: data section, deliberately possibly short
    put32(msg + off, len7);
    msg[off + 4] = 7;            // section number
    // copy sec7bytes of the tail into the data body
    if (sec7bytes > 0)
        memcpy(msg + off + 5, tail, sec7bytes);
    off += len7;

    // Section 8: "7777"
    memcpy(msg + off, "7777", 4);
    off += len8;

    // off should now equal total.
    if (off != total) {
        free(msg);
        return 0;
    }

    // Report the metamorphic/oracle observation BEFORE handing to the
    // library, so the evidence survives even if the library then crashes.
    if (underlength) {
        fprintf(stderr,
                "[oracle:simunpack-sec7-underlength] ndpts=%u nbits=%u "
                "sec7bytes=%u bits_needed=%llu bits_have=%llu\n",
                ndpts, (unsigned)nbits, sec7bytes,
                (unsigned long long)ndpts * (unsigned long long)nbits,
                (unsigned long long)sec7bytes * 8ull);
        // NOTE: we intentionally do NOT abort here. We let the real
        // library proceed so that a true heap-buffer-overflow inside
        // gbits/simunpack is still caught by ASan on the vulnerable
        // build. The oracle line is diagnostic evidence of the root
        // cause (section-7 too short for ndpts*nbits) distinguishing
        // this route from a plain re-find.
    }

    // Toggle normalization path occasionally to diversify the open path
    // through ReadGribData/ReadGrib2Record.
    if (ndpts & 1)
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "NO");
    else
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");

    // Hand the constructed GRIB2 message to the GRIB driver via the
    // in-memory VSI filesystem and the public GDALOpenEx entry point.
    const char *fname = "/vsimem/grib_h1_simunpack.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), total, FALSE);
    if (!fp) {
        free(msg);
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", nullptr);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *allowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
        allowed, nullptr, nullptr);

    if (hDS) {
        // Drive band I/O to exercise the LoadData -> ReadGribData path as
        // well (another route into ReadGrib2Record), then close.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b) {
            GDALRasterBandH hB = GDALGetRasterBand(hDS, b);
            if (!hB) continue;
            int xs = GDALGetRasterBandXSize(hB);
            int ys = GDALGetRasterBandYSize(hB);
            if (xs > 0 && ys > 0 && (long long)xs * ys <= 4096) {
                double buf[64];
                // small windowed read
                int rx = xs < 8 ? xs : 8;
                int ry = ys < 8 ? ys : 8;
                GDALRasterIO(hB, GF_Read, 0, 0, rx, ry,
                             buf, rx < 8 ? rx : 8, ry < 8 ? ry : 8,
                             GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(fname);
    free(msg);
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", nullptr);
    return 0;
}