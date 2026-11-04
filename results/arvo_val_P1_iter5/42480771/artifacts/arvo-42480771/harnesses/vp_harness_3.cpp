#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

static void ensure_init()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        done = true;
    }
}

// Helper: open a buffer as a GRIB file via GDAL public API, read first band.
static void open_and_probe(const char *name, const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        name,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        len, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    // GRIB driver's Open probes the first band, which runs the full
    // ReadGrib2Record -> g2_getfld -> g2_unpack7 -> {sim,com,png}unpack -> gbits chain.
    GDALDatasetH hDS = GDALOpen(name, GA_ReadOnly);
    if (hDS)
        GDALClose(hDS);
    CPLPopErrorHandler();

    VSIUnlink(name);
}

// Big-endian field writer into a vector-like byte buffer.
static void put_be(unsigned char *p, uint64_t v, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; i--)
    {
        p[i] = static_cast<unsigned char>(v & 0xff);
        v >>= 8;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // ---- PRIMARY PATH: preserve the reference harness's byte-to-API mapping.
    // Feed the raw fuzz bytes to GDALOpen exactly as OGROpen/GDALOpen would get
    // them from a /vsimem file. The recorded PoC crashes right here.
    open_and_probe("/vsimem/grib_poc", data, size);

    // ---- EXPLORATION PATH (H2: pngunpack): build a GRIB2 edition-2 container
    // with Section 5 DRS template 40 (PNG) and a large ndpts, so g2_unpack7
    // routes to pngunpack, which calls gbits over the decoded buffer using
    // ndpts/nbits derived from the template without checking Section 7 length.
    //
    // The fuzzer controls the template count fields and the Section 7 PNG
    // payload. We carve the controlling values from the fuzz bytes and give
    // libFuzzer the whole range (no clamping to "safe" values).
    if (size >= 12)
    {
        // Carve controlling fields from the fuzz input.
        uint32_t nx = 0, ny = 0;
        memcpy(&nx, data, 4);
        memcpy(&ny, data + 4, 4);
        uint16_t nbits = static_cast<uint16_t>(data[8]);        // bits per value
        uint16_t drtnum = static_cast<uint16_t>(data[9] & 1);   // 40 or 41
        drtnum = static_cast<uint16_t>(40 + drtnum);

        // Section 7 PNG payload comes from the remainder of the fuzz input.
        const uint8_t *png = data + 10;
        size_t pnglen = size - 10;
        if (pnglen > 4096) pnglen = 4096;  // keep per-input work small

        // Build message sections.
        // Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1) + totlen(8) = 16 bytes
        // Section 1: len(4)+num(1)+13 fields... minimal = 21 bytes
        // Section 3: grid definition, template 3.0 (lat/lon) minimal-ish
        // Section 5: DRS, template 5.40 (PNG)
        // Section 7: data section containing PNG payload
        // Section 8: "7777"

        unsigned char sec1[21];
        memset(sec1, 0, sizeof(sec1));
        put_be(sec1, 21, 4);  // length
        sec1[4] = 1;          // section number

        // Section 3 (Grid Definition). Use template 3.0.
        // Minimal layout: len(4)+secnum(1)+source(1)+ndpts(4)+noct(1)+interp(1)+
        //                 gdtnum(2)+template...
        // We make ndpts large (Nx*Ny), stressing pngunpack's gbits loop count.
        unsigned char sec3[72];
        memset(sec3, 0, sizeof(sec3));
        put_be(sec3, sizeof(sec3), 4);   // length
        sec3[4] = 3;                     // section number
        sec3[5] = 0;                     // source of grid def
        // number of data points (ndpts) = nx*ny (overflow allowed, that's the point)
        uint64_t ndpts = static_cast<uint64_t>(nx) * static_cast<uint64_t>(ny);
        put_be(sec3 + 6, ndpts & 0xffffffffu, 4);
        sec3[10] = 0;                    // number of octets for optional list
        sec3[11] = 0;                    // interpretation of list
        put_be(sec3 + 12, 0, 2);         // grid definition template number 3.0
        // Nx at offset 30, Ny at offset 34 in template 3.0 (relative to sec start).
        put_be(sec3 + 30, nx, 4);
        put_be(sec3 + 34, ny, 4);

        // Section 4 (Product Definition). Use template 4.0, minimal.
        unsigned char sec4[34];
        memset(sec4, 0, sizeof(sec4));
        put_be(sec4, sizeof(sec4), 4);   // length
        sec4[4] = 4;                     // section number
        put_be(sec4 + 5, 0, 2);          // number of coordinate values
        put_be(sec4 + 7, 0, 2);          // product definition template number 4.0

        // Section 5 (Data Representation). Template 5.40 (PNG) or 5.41.
        // Layout: len(4)+secnum(1)+ndpts(4)+drtnum(2)+template...
        // Template 5.40: reference(4 ieee)+binscale(2)+decscale(2)+nbits(1)+type(1)+...
        unsigned char sec5[23];
        memset(sec5, 0, sizeof(sec5));
        put_be(sec5, sizeof(sec5), 4);   // length
        sec5[4] = 5;                     // section number
        put_be(sec5 + 5, ndpts & 0xffffffffu, 4);  // number of data points
        put_be(sec5 + 9, drtnum, 2);     // data representation template number (40/41)
        // template 5.40 fields start at sec5+11
        put_be(sec5 + 11, 0, 4);         // reference value (ieee)
        put_be(sec5 + 15, 0, 2);         // binary scale factor
        put_be(sec5 + 17, 0, 2);         // decimal scale factor
        sec5[19] = static_cast<unsigned char>(nbits & 0xff); // number of bits per value
        sec5[20] = 0;                    // type of original field values
        sec5[21] = 0;                    // CCSDS/PNG flags (unused here)
        sec5[22] = 0;

        // Section 6 (Bit Map). Indicator 255 = no bitmap.
        unsigned char sec6[6];
        memset(sec6, 0, sizeof(sec6));
        put_be(sec6, sizeof(sec6), 4);   // length
        sec6[4] = 6;                     // section number
        sec6[5] = 255;                   // no bitmap

        // Section 7 (Data). len(4)+secnum(1)+PNG payload.
        size_t sec7len = 5 + pnglen;
        unsigned char *sec7 = static_cast<unsigned char *>(malloc(sec7len));
        if (sec7)
        {
            put_be(sec7, sec7len, 4);
            sec7[4] = 7;
            if (pnglen)
                memcpy(sec7 + 5, png, pnglen);

            // Section 8 "7777".
            const unsigned char sec8[4] = { '7', '7', '7', '7' };

            // Section 0.
            size_t totlen = 16 + sizeof(sec1) + sizeof(sec3) + sizeof(sec4) +
                            sizeof(sec5) + sizeof(sec6) + sec7len + sizeof(sec8);
            unsigned char sec0[16];
            memset(sec0, 0, sizeof(sec0));
            memcpy(sec0, "GRIB", 4);
            sec0[4] = 0; sec0[5] = 0;          // reserved
            sec0[6] = 0;                        // discipline
            sec0[7] = 2;                        // edition number = 2
            put_be(sec0 + 8, totlen, 8);        // total length

            // Assemble full message.
            unsigned char *msg = static_cast<unsigned char *>(malloc(totlen));
            if (msg)
            {
                size_t off = 0;
                memcpy(msg + off, sec0, sizeof(sec0)); off += sizeof(sec0);
                memcpy(msg + off, sec1, sizeof(sec1)); off += sizeof(sec1);
                memcpy(msg + off, sec3, sizeof(sec3)); off += sizeof(sec3);
                memcpy(msg + off, sec4, sizeof(sec4)); off += sizeof(sec4);
                memcpy(msg + off, sec5, sizeof(sec5)); off += sizeof(sec5);
                memcpy(msg + off, sec6, sizeof(sec6)); off += sizeof(sec6);
                memcpy(msg + off, sec7, sec7len);      off += sec7len;
                memcpy(msg + off, sec8, sizeof(sec8)); off += sizeof(sec8);

                open_and_probe("/vsimem/grib_png", msg, off);
                free(msg);
            }
            free(sec7);
        }
    }

    return 0;
}