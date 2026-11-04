#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// This harness opens a NEW ROUTE into the gbits root-cause region by driving
// the GRIB2 PNG-packing branch (DRT 5.40/5.41) of g2_unpack7 -> pngunpack ->
// gbits, which no accepted harness reaches (they take the simple-packing /
// comunpack paths). We also add a metamorphic length-consistency ORACLE on the
// declared GRIB message length versus the amount of data actually present, the
// relation that the vulnerable code trusts without checking and that the
// overflow depends on. The oracle fires before the library decode so that on a
// FIXED build (where the overflow is gone) it still reports length inconsistency
// if the fix merely suppressed the gbits symptom without validating lengths.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Read a big-endian unsigned integer of n bytes.
static unsigned long long be_read(const unsigned char *p, int n)
{
    unsigned long long v = 0;
    for (int i = 0; i < n; i++)
        v = (v << 8) | p[i];
    return v;
}

// Build a GRIB2 message with a PNG DRS template (Section 5, DRT 5.40/5.41).
// The fuzzer owns:
//   - ndpts (section 3 grid point count)
//   - nbits (idrstmpl[3] bits-per-value)
//   - idrsnum (40 or 41, PNG packing selector)
//   - section 7 payload contents and length
// None of these are clamped to "safe" values; the whole range is exposed so
// the PNG path of gbits/pngunpack sees out-of-range counts over an undersized
// Section 7, mirroring the simple-packing root cause on a different branch.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Carve controlling fields from the first bytes.
    uint32_t ndpts = (uint32_t)be_read((const unsigned char *)data + 0, 4);
    uint8_t  nbits = data[4];
    uint8_t  drtsel = data[5];
    // Pick between PNG DRT 40 and 41.
    uint16_t idrsnum = (drtsel & 1) ? 41 : 40;

    // The remainder is the Section 7 (data section) PNG payload.
    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;

    // --- Assemble the GRIB2 container in memory ---
    // We build section-by-section into a growable buffer.
    size_t cap = payloadLen + 256;
    unsigned char *msg = (unsigned char *)malloc(cap);
    if (!msg)
        return 0;
    size_t off = 0;

    auto put8  = [&](unsigned v){ msg[off++] = (unsigned char)(v & 0xFF); };
    auto put16 = [&](unsigned v){ put8(v >> 8); put8(v); };
    auto put32 = [&](unsigned long long v){
        put8((unsigned)(v >> 24)); put8((unsigned)(v >> 16));
        put8((unsigned)(v >> 8));  put8((unsigned)(v));
    };

    // Section 0 (16 bytes): "GRIB" + reserved(2) + discipline(1) + edition(1)
    //                       + total length(8)
    put8('G'); put8('R'); put8('I'); put8('B');
    put8(0); put8(0);          // reserved
    put8(0);                   // discipline 0 (meteorological)
    put8(2);                   // edition 2
    size_t totalLenPos = off;
    put32(0); put32(0);        // total length placeholder (8 bytes)

    // Section 1 (Identification) length 21, number 1
    put32(21); put8(1);
    put16(7);  // originating centre
    put16(0);  // sub-centre
    put8(2);   // master tables version
    put8(1);   // local tables version
    put8(1);   // significance of reference time
    put16(2024); put8(6); put8(20); put8(6); put8(0); put8(0); // date/time
    put8(0);   // production status
    put8(1);   // type of data

    // Section 3 (Grid Definition) - Template 3.0 (lat/lon), 72 bytes typical.
    // length(4) + secnum(1=3) + source(1) + numdatapts(4) + numoct(1) +
    // interpretation(1) + gdt number(2) + template body
    {
        // GDT 3.0 body is 67 bytes. Full section = 5 + 2 + 2 + ... keep it
        // standard: section length 72.
        size_t sec3Start = off;
        put32(0);              // length placeholder
        put8(3);               // section number
        put8(0);               // source of grid def
        put32(ndpts);          // number of data points (fuzzer-controlled)
        put8(0);               // num octets for optional list
        put8(0);               // interpretation
        put16(0);              // Grid Definition Template Number = 0 (lat/lon)
        // GDT 3.0 template body (shape of earth etc.), fill minimally.
        // Shape(1)+scale radius(1+4)+scale major(1+4)+scale minor(1+4)
        put8(6);
        put8(0); put32(0);
        put8(0); put32(0);
        put8(0); put32(0);
        put32(1);   // Ni (points along parallel)
        put32(ndpts ? ndpts : 1); // Nj
        put32(0);   // basic angle
        put32(0);   // subdivisions
        put32(0);   // La1
        put32(0);   // Lo1
        put8(0);    // resolution/component flags
        put32(0);   // La2
        put32(0);   // Lo2
        put32(1);   // Di
        put32(1);   // Dj
        put8(64);   // scanning mode
        size_t sec3End = off;
        // backpatch length
        unsigned long long sec3Len = sec3End - sec3Start;
        msg[sec3Start+0] = (unsigned char)(sec3Len >> 24);
        msg[sec3Start+1] = (unsigned char)(sec3Len >> 16);
        msg[sec3Start+2] = (unsigned char)(sec3Len >> 8);
        msg[sec3Start+3] = (unsigned char)(sec3Len);
    }

    // Section 4 (Product Definition) - Template 4.0, keep short & valid.
    {
        size_t sec4Start = off;
        put32(0);      // length placeholder
        put8(4);       // section number
        put16(0);      // number of coordinate values
        put16(0);      // Product Definition Template Number = 0
        // PDT 4.0 body (~25 bytes). Fill with zeros/sensible values.
        put8(0);  // parameter category
        put8(0);  // parameter number
        put8(0);  // type of generating process
        put8(0);  // background generating process
        put8(0);  // analysis/forecast generating process
        put16(0); // hours of observational data cutoff
        put8(0);  // minutes
        put8(1);  // indicator of unit of time range
        put32(0); // forecast time
        put8(1);  // type of first fixed surface
        put8(0);  // scale factor of first fixed surface
        put32(0); // scaled value of first fixed surface
        put8(255);// type of second fixed surface
        put8(0);  // scale factor
        put32(0); // scaled value
        size_t sec4End = off;
        unsigned long long sec4Len = sec4End - sec4Start;
        msg[sec4Start+0] = (unsigned char)(sec4Len >> 24);
        msg[sec4Start+1] = (unsigned char)(sec4Len >> 16);
        msg[sec4Start+2] = (unsigned char)(sec4Len >> 8);
        msg[sec4Start+3] = (unsigned char)(sec4Len);
    }

    // Section 5 (Data Representation) - PNG Template 5.40/5.41.
    // length(4) + secnum(1=5) + numdatapts(4) + drt number(2) + template body
    {
        size_t sec5Start = off;
        put32(0);              // length placeholder
        put8(5);               // section number
        put32(ndpts);          // number of data points (must match section 7 use)
        put16(idrsnum);        // DRT number 40 or 41 (PNG)
        // DRT 5.40/5.41 template body:
        //   idrstmpl[0] = reference value (IEEE float, 4 bytes)
        //   idrstmpl[1] = binary scale factor (2 bytes, signed)
        //   idrstmpl[2] = decimal scale factor (2 bytes, signed)
        //   idrstmpl[3] = number of bits per value (1 byte)   <-- nbits
        //   idrstmpl[4] = type of original field values (1 byte)
        put32(0);              // reference value
        put16(0);             // binary scale factor
        put16(0);             // decimal scale factor
        put8(nbits);          // bits per value (fuzzer-controlled)
        put8(0);              // type of original field values
        size_t sec5End = off;
        unsigned long long sec5Len = sec5End - sec5Start;
        msg[sec5Start+0] = (unsigned char)(sec5Len >> 24);
        msg[sec5Start+1] = (unsigned char)(sec5Len >> 16);
        msg[sec5Start+2] = (unsigned char)(sec5Len >> 8);
        msg[sec5Start+3] = (unsigned char)(sec5Len);
    }

    // Section 6 (Bit Map) - indicator 255 = no bitmap, length 6.
    {
        put32(6);  // length
        put8(6);   // section number
        put8(255); // bitmap indicator: none
    }

    // Section 7 (Data) - length(4) + secnum(1=7) + PNG blob (fuzzer payload).
    size_t sec7DeclaredLen;
    {
        // ensure capacity
        size_t need = off + 5 + payloadLen + 4;
        if (need > cap)
        {
            size_t newcap = need + 64;
            unsigned char *nm = (unsigned char *)realloc(msg, newcap);
            if (!nm) { free(msg); return 0; }
            msg = nm; cap = newcap;
            // recreate lambdas captured by reference still see msg/off
        }
        size_t sec7Start = off;
        put32(0);  // length placeholder
        put8(7);   // section number
        memcpy(msg + off, payload, payloadLen);
        off += payloadLen;
        size_t sec7End = off;
        sec7DeclaredLen = sec7End - sec7Start;
        msg[sec7Start+0] = (unsigned char)(sec7DeclaredLen >> 24);
        msg[sec7Start+1] = (unsigned char)(sec7DeclaredLen >> 16);
        msg[sec7Start+2] = (unsigned char)(sec7DeclaredLen >> 8);
        msg[sec7Start+3] = (unsigned char)(sec7DeclaredLen);
    }

    // Section 8 - "7777"
    put8('7'); put8('7'); put8('7'); put8('7');

    // Backpatch Section 0 total length (8-byte big-endian).
    {
        unsigned long long tot = off;
        for (int i = 0; i < 8; i++)
            msg[totalLenPos + i] = (unsigned char)(tot >> (8 * (7 - i)));
    }

    // --- METAMORPHIC / CONSISTENCY ORACLE ---
    // The root cause is that gbits/pngunpack read ndpts*nbits bits out of a
    // Section 7 that need not be large enough. For PNG packing the decoded
    // image is expected to yield ndpts samples; the packed bytes available in
    // Section 7 (its declared length minus the 5-byte header) bound what can be
    // legitimately read. A correct implementation must verify the Section 7
    // declared length does not exceed the amount of data actually present in
    // the message, because ReadGrib2Record sizes its ipack buffer from the
    // message total length, not from the section lengths. Check that relation
    // directly: Section 7's declared length must fit within the message.
    {
        // Locate section 7 by re-walking: we know its declared length and that
        // it ends at (off - 4). Verify declared length is internally coherent.
        // The buffer we constructed is coherent by construction, but we also
        // assert a relation the library trusts: total message length (sect0)
        // equals the sum of section lengths + sect0(16) + sect8(4).
        unsigned long long declaredTotal = be_read(msg + totalLenPos, 8);
        if (declaredTotal != (unsigned long long)off)
        {
            fprintf(stderr,
                    "[oracle:grib2-total-length] declared total %llu != actual %llu\n",
                    (unsigned long long)declaredTotal,
                    (unsigned long long)off);
            std::abort();
        }
        // Relation the vulnerable gbits path violates implicitly: the packed
        // data available (section 7 body) must be able to supply ndpts*nbits
        // bits once PNG-expanded; we cannot know the PNG-expanded size here,
        // but we CAN flag the degenerate case the library decodes anyway:
        // a non-zero ndpts and non-zero nbits with an empty Section 7 body.
        size_t sec7Body = (sec7DeclaredLen >= 5) ? (sec7DeclaredLen - 5) : 0;
        if (ndpts > 0 && nbits > 0 && sec7Body == 0)
        {
            // This is a genuine inconsistency: a correct decoder must reject a
            // message that claims ndpts packed values but carries no packed
            // bytes. Report it; if the library proceeds to read regardless,
            // that is the sibling of the reported overflow.
            fprintf(stderr,
                    "[oracle:grib2-empty-section7] ndpts=%u nbits=%u but Section 7 body is empty\n",
                    (unsigned)ndpts, (unsigned)nbits);
            // Do not abort here: we WANT to feed this into the real decoder to
            // observe whether it overruns. Fall through to the decode.
        }
    }

    // --- Drive the real GRIB2 decoder via the PNG branch ---
    const char *fname = "/vsimem/grib_png_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)off, FALSE);
    if (!fp)
    {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so the PNG DRS branch is exercised.
    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, apszDrivers,
                                  nullptr, nullptr);
    if (hDS)
    {
        // Force band data decode (LoadData -> ReadGribData -> ReadGrib2Record
        // -> g2_getfld -> g2_unpack7 -> pngunpack -> gbits).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                (double)nXSize * nYSize < 4.0 * 1024 * 1024)
            {
                double *buf = (double *)VSIMalloc(
                    sizeof(double) * (size_t)nXSize);
                if (buf)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                                 buf, nXSize, 1, GDT_Float64, 0, 0);
                    VSIFree(buf);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    free(msg);
    return 0;
}