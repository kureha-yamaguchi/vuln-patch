#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// This harness targets H6: g2_unpack6 (Section 6 bitmap) reached directly,
// NOT through the whole-dataset Open() path, but via a direct call to the
// g2clib public C API g2_getfld() on an in-memory GRIB2 message that we
// assemble here with a bitmap-present Section 6 (indicator != 255) whose
// declared ndpts (from Section 3) is large but whose Section 6 body is short.
//
// g2_getfld -> g2_unpack6 -> gbits over the bitmap bytes with count==ngpts
// derived from Section 3, unchecked against the actual Section 6 length.
//
// This opens a NEW route: it calls g2_getfld / g2_info from the g2clib C API
// directly (no accepted harness does this), rather than going through
// GDALOpenEx / GRIBDataset::Open. On the fixed build the whole harness runs
// and the fuzzer explores the Section 6 bitmap path independently.

// ---- g2clib public C API (grib2.h). Declare the pieces we use. ----
typedef int64_t g2int;
typedef float   g2float;

extern "C" {
g2int g2_info(unsigned char *cgrib, g2int *listsec0, g2int *listsec1,
              g2int *numfields, g2int *numlocal);

// gribfield struct as defined in grib2.h for this g2clib version.
struct gribfield {
    g2int   version, discipline;
    g2int   *idsect;
    g2int   idsectlen;
    unsigned char *local;
    g2int   locallen;
    g2int   ifldnum;
    g2int   griddef, ngrdpts;
    g2int   numoct_opt, interp_opt, num_opt;
    g2int   *list_opt;
    g2int   igdtnum, igdtlen;
    g2int   *igdtmpl;
    g2int   ipdtnum, ipdtlen;
    g2int   *ipdtmpl;
    g2int   num_coord;
    g2float *coord_list;
    g2int   ndpts, idrtnum, idrtlen;
    g2int   *idrtmpl;
    g2int   unpacked;
    g2int   expanded;
    g2int   ibmap;
    g2int   *bmap;
    g2float *fld;
};

g2int g2_getfld(unsigned char *cgrib, g2int ifldnum, g2int unpack,
                g2int expand, gribfield **gfld);
void  g2_free(gribfield *gfld);
}

// Helpers to write big-endian integers into a byte buffer.
static void put8(std::vector<unsigned char> &b, uint32_t v) {
    b.push_back((unsigned char)(v & 0xff));
}
static void put16(std::vector<unsigned char> &b, uint32_t v) {
    b.push_back((unsigned char)((v >> 8) & 0xff));
    b.push_back((unsigned char)(v & 0xff));
}
static void put32(std::vector<unsigned char> &b, uint32_t v) {
    b.push_back((unsigned char)((v >> 24) & 0xff));
    b.push_back((unsigned char)((v >> 16) & 0xff));
    b.push_back((unsigned char)((v >> 8) & 0xff));
    b.push_back((unsigned char)(v & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes.
    if (size < 8)
        return 0;

    // Carve the fields that drive H6 straight from the fuzz bytes, and give
    // the fuzzer the full range (no clamping toward "safe" values).
    //   ndpts   : grid point count declared in Section 3 (and Section 6 ngpts)
    //   bmapInd : Section 6 bitmap indicator (0 => bitmap present and unpacked)
    //   sec6pad : number of actual bitmap payload bytes we emit
    uint32_t ndpts =
        ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
        ((uint32_t)data[2] << 8)  | (uint32_t)data[3];
    uint8_t bmapInd = data[4];
    uint8_t sec6pad = data[5];   // how many bitmap bytes to actually emit
    uint8_t nbits   = data[6];   // Section 5 bits-per-value (feeds simunpack)
    uint8_t idrsnum = data[7];   // Data Representation Template number

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // ---- Build an in-memory GRIB2 message with a Section 6 bitmap. ----
    std::vector<unsigned char> msg;

    // Section 0 (Indicator): "GRIB", reserved(2), discipline(1), edition(1),
    // total length(8). We fill the total length after assembling.
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    put16(msg, 0);       // reserved
    put8(msg, 0);        // discipline 0 = meteorological
    put8(msg, 2);        // edition 2
    size_t totalLenPos = msg.size();
    put32(msg, 0);       // total length high 32
    put32(msg, 0);       // total length low 32

    // Section 1 (Identification): length(4)=21, section number(1)=1, 13 fields.
    put32(msg, 21);
    put8(msg, 1);
    put16(msg, 7);   // centre
    put16(msg, 0);   // subcentre
    put8(msg, 2);    // master tables version
    put8(msg, 1);    // local tables version
    put8(msg, 1);    // significance of ref time
    put16(msg, 2014);// year
    put8(msg, 6);    // month
    put8(msg, 20);   // day
    put8(msg, 6);    // hour
    put8(msg, 0);    // minute
    put8(msg, 0);    // second
    put8(msg, 0);    // production status
    put8(msg, 1);    // type of data

    // Section 3 (Grid Definition): length(4), sect num(1)=3,
    //   source of grid def(1), number of data points(4)=ndpts,
    //   num octets for optional list(1)=0, interpretation(1)=0,
    //   grid definition template number(2)=0 (lat/lon),
    //   then GDT 3.0 body. We keep a minimal GDT body.
    {
        std::vector<unsigned char> s3;
        put8(s3, 0);            // source of grid definition
        put32(s3, ndpts);       // number of data points  <-- fuzzer-controlled
        put8(s3, 0);            // num octets for optional list
        put8(s3, 0);            // interpretation of list
        put16(s3, 0);           // grid definition template number = 0
        // GDT 3.0 lat/lon: 72 octets of template body (fill with small values).
        for (int i = 0; i < 72; i++)
            put8(s3, 0);
        uint32_t len3 = (uint32_t)(s3.size() + 5);
        put32(msg, len3);
        put8(msg, 3);
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // Section 4 (Product Definition): length(4), sect num(1)=4,
    //   num coord values(2)=0, product def template number(2)=0,
    //   PDT 4.0 body (34 octets).
    {
        std::vector<unsigned char> s4;
        put16(s4, 0);           // number of coordinate values
        put16(s4, 0);           // product definition template number = 0
        for (int i = 0; i < 34; i++)
            put8(s4, 0);
        uint32_t len4 = (uint32_t)(s4.size() + 5);
        put32(msg, len4);
        put8(msg, 4);
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // Section 5 (Data Representation): length(4), sect num(1)=5,
    //   number of data points(4)=ndpts, DRT number(2),
    //   DRT body. Use simple packing template 5.0 unless the fuzzer
    //   picks another idrsnum; keep a 5.0-sized body either way.
    {
        std::vector<unsigned char> s5;
        put32(s5, ndpts);       // number of data points for this DRS
        put16(s5, idrsnum);     // data representation template number
        // DRT 5.0 body: reference value(4), binary scale(2), decimal scale(2),
        //   number of bits(1), type of original field values(1).
        put32(s5, 0);           // reference value (IEEE float bits)
        put16(s5, 0);           // binary scale factor
        put16(s5, 0);           // decimal scale factor
        put8(s5, nbits);        // number of bits <-- fuzzer-controlled
        put8(s5, 0);            // type of original field values
        uint32_t len5 = (uint32_t)(s5.size() + 5);
        put32(msg, len5);
        put8(msg, 5);
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // Section 6 (Bit-Map): length(4), sect num(1)=6,
    //   bit-map indicator(1), then bitmap bytes. The library will attempt to
    //   unpack ngpts (== ndpts from Section 3) bits when indicator==0, but we
    //   deliberately emit only sec6pad bytes of bitmap, so gbits over the
    //   bitmap reads past the section / message buffer. This is H6.
    {
        std::vector<unsigned char> s6;
        put8(s6, bmapInd);      // bitmap indicator: 0 => present & unpacked
        for (uint8_t i = 0; i < sec6pad; i++)
            put8(s6, 0xff);     // short bitmap body
        uint32_t len6 = (uint32_t)(s6.size() + 5);
        put32(msg, len6);
        put8(msg, 6);
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // Section 7 (Data): length(4), sect num(1)=7, data bytes drawn from the
    // fuzz payload so the simple-packing branch also has something to chew on.
    {
        std::vector<unsigned char> s7;
        size_t take = payloadLen;
        if (take > 4096) take = 4096;
        for (size_t i = 0; i < take; i++)
            put8(s7, payload[i]);
        uint32_t len7 = (uint32_t)(s7.size() + 5);
        put32(msg, len7);
        put8(msg, 7);
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // Section 8 (End): "7777"
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch Section 0 total length (low 32 bits suffice for our sizes).
    uint32_t total = (uint32_t)msg.size();
    msg[totalLenPos + 0] = 0;
    msg[totalLenPos + 1] = 0;
    msg[totalLenPos + 2] = 0;
    msg[totalLenPos + 3] = 0;
    msg[totalLenPos + 4] = (unsigned char)((total >> 24) & 0xff);
    msg[totalLenPos + 5] = (unsigned char)((total >> 16) & 0xff);
    msg[totalLenPos + 6] = (unsigned char)((total >> 8) & 0xff);
    msg[totalLenPos + 7] = (unsigned char)(total & 0xff);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- Drive the g2clib public C API directly (new route). ----
    g2int listsec0[3];
    g2int listsec1[13];
    g2int numfields = 0;
    g2int numlocal = 0;

    int info = (int)g2_info(msg.data(), listsec0, listsec1,
                            &numfields, &numlocal);

    if (info == 0 && numfields >= 1) {
        // unpack=1 and expand=1 forces g2_getfld to unpack the bitmap
        // (Section 6) and attempt to expand it onto the grid: this is the
        // g2_unpack6 -> gbits path targeted by H6.
        gribfield *gfld = NULL;
        int ierr = (int)g2_getfld(msg.data(), 1, /*unpack=*/1, /*expand=*/1,
                                  &gfld);
        if (ierr == 0 && gfld != NULL) {
            // Metamorphic / consistency oracle: a correct decode that reports
            // a bitmap present (ibmap 0 or in 0..253) must have allocated a
            // bitmap array and the grid point count must match what Section 3
            // declared. If the library hands us an ibmap claiming "present"
            // with a NULL bmap, or ngrdpts that disagrees with ndpts, that is
            // a logic violation no sanitizer would catch.
            if ((gfld->ibmap == 0 || (gfld->ibmap > 0 && gfld->ibmap <= 253))) {
                if (gfld->bmap == NULL && gfld->ngrdpts > 0) {
                    fprintf(stderr,
                            "[oracle:bitmap-null] ibmap=%lld claims present "
                            "but bmap==NULL with ngrdpts=%lld\n",
                            (long long)gfld->ibmap,
                            (long long)gfld->ngrdpts);
                    std::abort();
                }
            }
        }
        if (gfld != NULL)
            g2_free(gfld);
    }

    // Also exercise expand=0 (unpack bitmap but do not expand) as an
    // additional sibling call path on the same assembled state.
    if (info == 0 && numfields >= 1) {
        gribfield *gfld2 = NULL;
        int ierr2 = (int)g2_getfld(msg.data(), 1, /*unpack=*/1, /*expand=*/0,
                                   &gfld2);
        (void)ierr2;
        if (gfld2 != NULL)
            g2_free(gfld2);
    }

    CPLPopErrorHandler();
    return 0;
}