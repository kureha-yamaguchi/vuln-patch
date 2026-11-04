#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Harness H2: drive a crafted GRIB2 message into the GRIB driver so that
// g2_getfld -> g2_unpack7 selects the spectral simple/complex DRS templates
// (DRT 5.50 / 5.51). ndpts (from section 3 Nx*Ny) and nbits (DRS template
// byte) are owned by the fuzzer and left unclamped so that a short section 7
// against a large ndpts*nbits over-reads the message buffer via gbits.

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/grib_h2.grib2"
#endif

static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized)
    {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem");
        initialized = true;
    }

    // Carve controlling fields from the fuzz input.
    // Need a handful of bytes to drive Nx, Ny, nbits, template selector.
    if (size < 16)
        return 0;

    const uint32_t Nx = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                        ((uint32_t)data[2] << 8) | (uint32_t)data[3];
    const uint32_t Ny = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                        ((uint32_t)data[6] << 8) | (uint32_t)data[7];
    const uint8_t nbits = data[8];
    // DRS template selector: fuzzer chooses between spectral simple/complex
    const uint16_t drsnum = (data[9] & 1) ? 51 : 50;

    // Remaining payload used as the (deliberately short) section 7 data.
    const uint8_t *payload = data + 10;
    const size_t payloadLen = size - 10;

    // Build a GRIB2 message in memory.
    // Sections: 0 (indicator), 1 (identification), 3 (grid def), 4 (product
    // def), 5 (data representation), 7 (data), 8888 end.

    // --- Section 1 (Identification) ---
    // Minimal 21-octet section 1.
    const int lenSec1 = 21;
    // --- Section 3 (Grid Definition) ---
    // Use grid template 3.0 (lat/lon). We only need Nx/Ny for ndpts.
    // Grid template 3.0 is 72 octets; section header is 14 octets for the
    // first fixed fields up to template start.
    // We lay out section 3 with GDT 3.0 placing Nx at the correct offset.
    // Section 3 structure:
    //   1-4   length
    //   5     section number (3)
    //   6     source of grid def
    //   7-10  number of data points (ndpts)
    //   11    number of octets for optional list
    //   12    interpretation of list
    //   13-14 grid definition template number
    //   15..  grid definition template
    const int gdtLen = 72;          // template 3.0 body
    const int lenSec3 = 14 + gdtLen;

    // --- Section 4 (Product Definition) ---
    // Use PDT 4.0 (34 octets of template). Section 4 structure:
    //   1-4   length
    //   5     section number (4)
    //   6-7   number of coordinate values
    //   8-9   product definition template number
    //   10..  product definition template
    const int pdtLen = 34;
    const int lenSec4 = 9 + pdtLen;

    // --- Section 5 (Data Representation) ---
    // Structure:
    //   1-4   length
    //   5     section number (5)
    //   6-9   number of data points (ndpts)
    //   10-11 data representation template number
    //   12..  data representation template
    // For DRT 5.0/5.50/5.51 the template holds: reference(4), binary scale(2),
    // decimal scale(2), nbits(1), type(1), ... For spectral (50/51) additional
    // fields. We provide a generous template buffer.
    const int drtLen = 40;
    const int lenSec5 = 11 + drtLen;

    // --- Section 7 (Data) ---
    // Keep this deliberately short relative to ndpts*nbits.
    const int lenSec7 = 5 + (int)payloadLen;

    const int sec0Len = 16;
    const int sec8Len = 4;

    const int totalLen = sec0Len + lenSec1 + lenSec3 + lenSec4 + lenSec5 +
                         lenSec7 + sec8Len;

    unsigned char *msg = (unsigned char *)calloc(1, (size_t)totalLen + 16);
    if (!msg)
        return 0;

    int off = 0;

    // --- Section 0 (Indicator Section) ---
    memcpy(msg + off, "GRIB", 4);
    msg[off + 4] = 0;     // reserved
    msg[off + 5] = 0;     // reserved
    msg[off + 6] = 0;     // discipline
    msg[off + 7] = 2;     // edition number = 2
    put_u32(msg + off + 8, 0);               // total length high dword = 0
    put_u32(msg + off + 12, (uint32_t)totalLen); // total length
    off += sec0Len;

    // --- Section 1 (Identification) ---
    put_u32(msg + off, (uint32_t)lenSec1);
    msg[off + 4] = 1;     // section number
    // remaining octets left as zeros (acceptable minimal identification)
    off += lenSec1;

    // --- Section 3 (Grid Definition) ---
    {
        unsigned char *s3 = msg + off;
        put_u32(s3, (uint32_t)lenSec3);
        s3[4] = 3;        // section number
        s3[5] = 0;        // source of grid definition
        // number of data points (ndpts) = Nx * Ny (unclamped; fuzzer owns)
        put_u32(s3 + 6, (uint32_t)(Nx * Ny));
        s3[10] = 0;       // no optional list
        s3[11] = 0;       // interpretation
        put_u16(s3 + 12, 0); // grid definition template number = 3.0
        // grid template 3.0 body: Nx at octets 31-34, Ny at 35-38 (1-based)
        // template begins at octet 15 (0-based offset 14)
        unsigned char *gdt = s3 + 14;
        // shape of earth etc left zero; place Nx/Ny.
        // In template 3.0, Ni (Nx) is at template-relative octets 17-20,
        // Nj (Ny) at 21-24 (0-based 16..23 within template body).
        put_u32(gdt + 16, Nx);
        put_u32(gdt + 20, Ny);
        off += lenSec3;
    }

    // --- Section 4 (Product Definition) ---
    {
        unsigned char *s4 = msg + off;
        put_u32(s4, (uint32_t)lenSec4);
        s4[4] = 4;        // section number
        put_u16(s4 + 5, 0); // number of coordinate values
        put_u16(s4 + 7, 0); // product definition template number = 4.0
        // template body left as zeros
        off += lenSec4;
    }

    // --- Section 5 (Data Representation) ---
    {
        unsigned char *s5 = msg + off;
        put_u32(s5, (uint32_t)lenSec5);
        s5[4] = 5;        // section number
        put_u32(s5 + 5, (uint32_t)(Nx * Ny)); // ndpts
        put_u16(s5 + 9, drsnum);              // DRT number 50 or 51 (spectral)
        unsigned char *drt = s5 + 11;
        // DRT template layout (shared leading fields with 5.0):
        //  octets 1-4  reference value (IEEE float)
        //  octets 5-6  binary scale factor
        //  octets 7-8  decimal scale factor
        //  octet  9    number of bits (nbits)  -> idrstmpl[3]
        //  octet  10   type of original field values
        drt[0] = 0; drt[1] = 0; drt[2] = 0; drt[3] = 0; // reference = 0.0
        put_u16(drt + 4, 0); // binary scale
        put_u16(drt + 6, 0); // decimal scale
        drt[8] = nbits;      // nbits -> idrstmpl[3]
        drt[9] = 0;          // type
        // For spectral templates (5.50/5.51) subsequent fields (real part of
        // (0,0) coeff, and for 5.51 JJ/KK/MM/Ts/spectral type) left as zeros;
        // this still drives the gbits over-read via simunpack/specunpack.
        off += lenSec5;
    }

    // --- Section 7 (Data) ---
    {
        unsigned char *s7 = msg + off;
        put_u32(s7, (uint32_t)lenSec7);
        s7[4] = 7;        // section number
        if (payloadLen > 0)
            memcpy(s7 + 5, payload, payloadLen);
        off += lenSec7;
    }

    // --- Section 8 (End Section) ---
    memcpy(msg + off, "7777", 4);
    off += sec8Len;

    // Hand the crafted message to the GRIB driver through the public API.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME, reinterpret_cast<GByte *>(msg), (vsi_l_offset)off,
        FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const apszDrivers[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER, apszDrivers,
                                  nullptr, nullptr);
    if (hDS)
    {
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            if (nXSize <= 0)
                continue;
            double *buf = (double *)VSIMalloc(sizeof(double) * (size_t)nXSize);
            if (buf)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             buf, nXSize, 1, GDT_Float64, 0, 0);
                VSIFree(buf);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    free(msg);

    return 0;
}