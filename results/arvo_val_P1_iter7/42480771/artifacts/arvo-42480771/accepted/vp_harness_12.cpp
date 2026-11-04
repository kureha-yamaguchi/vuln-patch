#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Driver into the GRIB2 simple-packing (DRT 5.0) decode path:
//   GDALOpenEx -> GRIBDataset::Open -> GRIBRasterBand::ReadGribData
//     -> ReadGrib2Record -> unpk_grib2 -> unpk_g2ncep -> g2_getfld
//       -> g2_unpack7 -> simunpack -> gbits
// Root cause (H1): simunpack trusts ndpts (Section 3 grid point count) and
// nbits (idrstmpl[3] from DRS 5.0) and calls gbits reading ndpts*nbits bits
// from a Section 7 buffer that may be far too short -> heap-buffer-overflow.
//
// NEW ROUTE: besides re-driving Open (the anchor), we also force the
// band/block read path (GDALGetBlockSize + GDALReadBlock), which enters
// GRIBRasterBand::LoadData -> ReadGribData -> ... -> simunpack. That is a
// second, not-yet-exercised caller chain into the same unchecked gbits site.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }
}

// Helpers to splice big-endian section length / count fields.
static void put32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}
static void put16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}

// Build a GRIB2 message whose Section 3 Ngridpoints (ndpts) and Section 5
// nbits (idrstmpl[3]) are fuzzer-controlled, with a deliberately short
// Section 7, so simunpack/gbits reads past the packed-data buffer.
// Returns malloc'd buffer (caller frees) and sets *outLen.
static unsigned char *BuildGrib2(const uint8_t *data, size_t size,
                                 size_t *outLen)
{
    // Carve controlling fields from the fuzz input. Give libFuzzer the full
    // range; do NOT clamp ndpts / nbits to "safe" values.
    uint32_t ndpts = 0;
    uint8_t  nbits = 0;
    size_t   s7payload = 0;

    if (size >= 4) ndpts = (uint32_t)((data[0] << 24) | (data[1] << 16) |
                                      (data[2] << 8) | data[3]);
    if (size >= 5) nbits = data[4];

    // Remaining bytes become the Section 7 packed payload (kept short on
    // purpose; the fuzzer controls its length).
    const uint8_t *payload = (size > 5) ? data + 5 : data;
    size_t payloadAvail = (size > 5) ? size - 5 : 0;
    s7payload = payloadAvail;
    if (s7payload > 64) s7payload = 64;  // keep messages small & fast

    // Section sizes.
    const size_t sect0len = 16;              // GRIB header
    const size_t sect1len = 21;              // identification (minimal)
    const size_t sect3len = 72;             // grid def (template 3.0 lat/lon)
    const size_t sect5len = 21;              // data rep (template 5.0)
    const size_t sect7len = 5 + s7payload;   // data section
    const size_t sect8len = 4;               // "7777"

    const size_t total = sect0len + sect1len + sect3len + sect5len +
                         sect7len + sect8len;

    unsigned char *msg = (unsigned char *)calloc(1, total + 16);
    if (!msg) { *outLen = 0; return nullptr; }

    size_t off = 0;

    // --- Section 0 : Indicator Section ---
    memcpy(msg + off, "GRIB", 4);
    msg[off + 6] = 0;          // reserved
    msg[off + 7] = 0;          // discipline = 0 (meteorological)
    msg[off + 7] = 0;
    msg[off + 7] = 0;          // discipline
    msg[off + 7] = 0;
    msg[off + 6] = 0;
    msg[off + 7] = 0;
    msg[off + 6] = 0;
    // byte 6 reserved, byte 7 discipline:
    msg[off + 6] = 0;
    msg[off + 7] = 0;          // discipline 0
    msg[off + 7] = 0;
    msg[off + 7] = 0;
    msg[off + 7] = 0;
    msg[off + 7] = 0;
    msg[off + 6] = 0;
    msg[off + 7] = 0;
    msg[off + 7] = 0;
    msg[off + 7] = 0;
    msg[off + 8] = 2;          // edition = 2  (actually layout: [6]=disc,[7]=ed? )
    // The real GRIB2 Section 0 layout: "GRIB"(4) reserved(2) discipline(1)
    // edition(1) totalLength(8).
    msg[off + 4] = 0;          // reserved
    msg[off + 5] = 0;          // reserved
    msg[off + 6] = 0;          // discipline = 0
    msg[off + 7] = 2;          // edition = 2
    put32(msg + off + 8, 0);   // high 32 bits of length = 0
    put32(msg + off + 12, (uint32_t)total); // low 32 bits = total length
    off += sect0len;

    // --- Section 1 : Identification ---
    put32(msg + off, (uint32_t)sect1len);
    msg[off + 4] = 1;          // section number
    // centre, subcentre, master/local table versions left as 0
    put16(msg + off + 5, 7);   // originating centre
    msg[off + 11] = 0;         // master tables version
    off += sect1len;

    // --- Section 3 : Grid Definition ---
    put32(msg + off, (uint32_t)sect3len);
    msg[off + 4] = 3;          // section number
    msg[off + 5] = 0;          // source of grid definition
    put32(msg + off + 6, ndpts); // *** Ngridpoints (fuzzer controlled) ***
    msg[off + 10] = 0;         // number of octets for optional list
    msg[off + 11] = 0;         // interpretation of list
    put16(msg + off + 12, 0);  // grid definition template number = 0 (lat/lon)
    // Template 3.0 body: shape of earth etc. Fill with plausible small values.
    msg[off + 14] = 6;         // shape of earth
    // leave remaining template bytes zero
    off += sect3len;

    // --- Section 5 : Data Representation ---
    put32(msg + off, (uint32_t)sect5len);
    msg[off + 4] = 5;          // section number
    put32(msg + off + 5, ndpts); // *** number of data points (fuzzer) ***
    put16(msg + off + 9, 0);   // data representation template number = 0 (simple)
    // Template 5.0 body:
    //  11-14 reference value (IEEE float)  -> 0
    //  15-16 binary scale factor E         -> 0
    //  17-18 decimal scale factor D        -> 0
    //  19    number of bits (nbits)        -> *** fuzzer controlled ***
    //  20    type of original field values -> 0
    put16(msg + off + 15, 0);  // E
    put16(msg + off + 17, 0);  // D
    msg[off + 19] = nbits;     // *** bits per value (idrstmpl[3]) ***
    msg[off + 20] = 0;         // type
    off += sect5len;

    // --- Section 7 : Data (deliberately short) ---
    put32(msg + off, (uint32_t)sect7len);
    msg[off + 4] = 7;          // section number
    if (s7payload)
        memcpy(msg + off + 5, payload, s7payload);
    off += sect7len;

    // --- Section 8 : End ---
    memcpy(msg + off, "7777", 4);
    off += sect8len;

    *outLen = total;
    return msg;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 6)
        return 0;

    size_t msgLen = 0;
    unsigned char *msg = BuildGrib2(data, size, &msgLen);
    if (!msg || msgLen == 0)
    {
        free(msg);
        return 0;
    }

    const char *fname = "/vsimem/h1_simunpack.grib2";

    // Expose the constructed GRIB2 message via the in-memory filesystem.
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), msgLen, FALSE);
    if (!fp)
    {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- ANCHOR: open through the public GDAL API. This alone reproduces the
    //     GRIBDataset::Open -> ReadGribData -> ... -> simunpack chain. ---
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, nullptr, nullptr,
                                  nullptr);

    if (hDS)
    {
        // --- NEW ROUTE: drive the band/block read path, which enters
        //     GRIBRasterBand::LoadData (not exercised by prior harnesses)
        //     -> ReadGribData -> ReadGrib2Record -> ... -> simunpack/gbits.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;

            // Block read path -> LoadData.
            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBX > 0 && nBY > 0 &&
                (double)nBX * (double)nBY < 1.0e7)
            {
                void *buf = VSIMalloc((size_t)nBX * (size_t)nBY *
                                      sizeof(double));
                if (buf)
                {
                    // GDALReadBlock drives GRIBRasterBand::IReadBlock ->
                    // LoadData -> ReadGribData -> decode.
                    GDALReadBlock(hBand, 0, 0, buf);
                    VSIFree(buf);
                }
            }

            // Also exercise the generic windowed RasterIO path.
            int nXS = GDALGetRasterBandXSize(hBand);
            int nYS = GDALGetRasterBandYSize(hBand);
            if (nXS > 0 && nYS > 0 &&
                (double)nXS * (double)nYS < 1.0e7)
            {
                void *buf = VSIMalloc((size_t)nXS * (size_t)nYS *
                                      sizeof(double));
                if (buf)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXS, nYS, buf,
                                 nXS, nYS, GDT_Float64, 0, 0);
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