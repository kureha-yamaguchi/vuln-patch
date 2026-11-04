/******************************************************************************
 * GRIB2 section-3 variant harness (H3: g2_unpack3 route into gbits)
 *
 * Anchors on the recorded PoC's byte->API mapping (raw GRIB2 message handed
 * to the GDAL GRIB driver via GDALOpenEx on an in-memory /vsimem file), but
 * splices the fuzz bytes into section 3 (the grid definition section) so that
 * its length field and its grid/number-of-datapoints template entries are
 * driven by the fuzzer.  g2_getfld -> g2_unpack3 reads the GDT template with
 * gbits using a template-entry count and section-3 length that are not
 * cross-checked against the actual section bytes; a short section 3 whose
 * template demands many gbits reads overruns the cgrib buffer the same way
 * the simunpack/section-7 PoC did -- the SAME root cause at a sibling site.
 *
 * On the fixed build the known section-7 crash is gone, so the whole harness
 * runs and the fuzzer explores the section-3 route from here.
 ****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include "gdal.h"
#include "gdal_priv.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        done = true;
    }
}

// Write a big-endian unsigned integer of nbytes into buf.
static void PutBE(unsigned char *buf, uint64_t v, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; --i)
    {
        buf[i] = (unsigned char)(v & 0xFF);
        v >>= 8;
    }
}

#define MEM_NAME "/vsimem/grib_sect3_fuzz.grb2"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We need a handful of control bytes to drive section 3; the rest is
    // payload that becomes the (fuzzable) tail of the message.
    if (size < 16)
        return 0;

    // --- Carve controlling fields from the fuzz input (give the fuzzer the
    //     whole range; do NOT clamp to "safe" values) ---------------------
    // Section 3 length field (16 bits here -> small, inconsistent with the
    // template demands that follow).
    uint32_t sec3_len   = ((uint32_t)data[0] << 8) | data[1];
    // Grid Definition Template number (section 3, octets 13-14).
    uint32_t gdtnum     = ((uint32_t)data[2] << 8) | data[3];
    // Number of data points (section 3, octets 7-10) -> feeds ndpts and the
    // gbits iteration counts downstream.
    uint32_t ndpts      = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                          ((uint32_t)data[6] << 8) | data[7];
    // Source of grid definition (octet 6) and interpretation / number of
    // optional list octets (octets 11-12) -- all fuzzer owned.
    uint8_t  src_gd     = data[8];
    uint8_t  numoct     = data[9];
    uint8_t  interp     = data[10];

    const uint8_t *payload = data + 11;
    size_t payload_len = size - 11;

    // --- Build the GRIB2 container in-harness -----------------------------
    // Layout:
    //   SECT0: "GRIB" + reserved(2) + discipline(1) + edition=2(1) + totlen(8)
    //   SECT1: identification section (minimal, length 21)
    //   SECT3: grid definition section (fuzzer-driven length/template)
    //   payload tail (fuzzer bytes) stands in for the GDT/optlist body and
    //   whatever follows -- deliberately short vs. the advertised demands.

    // Section 1: standard minimal identification section, 21 octets.
    static const unsigned char sect1[21] = {
        0x00, 0x00, 0x00, 0x15, // length = 21
        0x01,                   // section number = 1
        0x00, 0x07,             // originating centre
        0x00, 0x00,             // sub-centre
        0x02,                   // master tables version
        0x01,                   // local tables version
        0x01,                   // significance of ref time
        0x07, 0xDE,             // year 2014
        0x06, 0x14,             // month, day
        0x06, 0x00, 0x00,       // hour, minute, second
        0x00, 0x01              // production status, type of data
    };

    // Section 3 header (fixed part, 14 octets before the GDT body):
    //   length(4), secnum=3(1), src of grid def(1), ndatapoints(4),
    //   numoct for optlist(1), interpretation(1), gdtnum(2)
    unsigned char sect3hdr[14];
    PutBE(sect3hdr, sec3_len, 4);
    sect3hdr[4] = 0x03;                 // section number 3
    sect3hdr[5] = src_gd;
    PutBE(sect3hdr + 6, ndpts, 4);
    sect3hdr[10] = numoct;
    sect3hdr[11] = interp;
    PutBE(sect3hdr + 12, gdtnum, 2);

    const size_t sect0_len = 16;
    const size_t total =
        sect0_len + sizeof(sect1) + sizeof(sect3hdr) + payload_len;

    unsigned char *msg = (unsigned char *)malloc(total);
    if (!msg)
        return 0;

    size_t off = 0;

    // SECT0
    msg[off++] = 'G';
    msg[off++] = 'R';
    msg[off++] = 'I';
    msg[off++] = 'B';
    msg[off++] = 0x00;  // reserved
    msg[off++] = 0x00;  // reserved
    msg[off++] = 0x00;  // discipline
    msg[off++] = 0x02;  // edition 2
    // total length (8 bytes big-endian)
    PutBE(msg + off, (uint64_t)total, 8);
    off += 8;

    // SECT1
    memcpy(msg + off, sect1, sizeof(sect1));
    off += sizeof(sect1);

    // SECT3 header
    memcpy(msg + off, sect3hdr, sizeof(sect3hdr));
    off += sizeof(sect3hdr);

    // Fuzzer payload tail (GDT body / remaining message, intentionally not
    // guaranteed to cover the template's gbits demands).
    if (payload_len)
        memcpy(msg + off, payload, payload_len);
    off += payload_len;

    // --- Drive the real GRIB driver via the public API --------------------
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_NAME, reinterpret_cast<GByte *>(msg), (vsi_l_offset)total,
        FALSE /* harness still owns msg */);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *drivers[] = {"GRIB", nullptr};
    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpenEx(MEM_NAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         drivers, nullptr, nullptr);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_NAME);
        free(msg);
        return 0;
    }

    if (hDS)
    {
        // Force the band read path (LoadData/ReadGribData -> ReadGrib2Record
        // -> g2_getfld -> g2_unpack3) via a raster IO request, exercising the
        // decode even for paths Open() alone might short-circuit.
        try
        {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;
                int nx = GDALGetRasterBandXSize(hBand);
                int ny = GDALGetRasterBandYSize(hBand);
                if (nx > 0 && ny > 0)
                {
                    int rx = nx > 8 ? 8 : nx;
                    int ry = ny > 8 ? 8 : ny;
                    double buf[64];
                    GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, buf, rx, ry,
                                 GDT_Float64, 0, 0);
                }
            }
        }
        catch (...)
        {
            // fall through to cleanup
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_NAME);
    free(msg);
    return 0;
}