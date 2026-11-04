#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#include <cstring>

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Open the given memory buffer as a GDAL dataset (GRIB driver will pick it up).
static void TryOpen(const char *pszName, const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszName,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        len, FALSE);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(pszName, GA_ReadOnly);
    if (hDS)
    {
        // Touch band data to drive LoadData/ReadGribData on later bands too.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 && nXSize <= 256 && nYSize <= 256)
            {
                double adfBuf[256];
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             adfBuf, nXSize, 1, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }
    VSIUnlink(pszName);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- ANCHOR: feed the raw PoC bytes to GDALOpen exactly (no re-encode). ----
    // This reproduces the recorded crash path:
    //   GDALOpen -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
    //     -> unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> ... -> gbits
    TryOpen("/vsimem/grib_anchor.grib2", data, size);

    // ---- EXPLORE (H2: pngunpack, idrsnum 40/41) ----
    // Build a GRIB2 container from fixed scaffold bytes and splice fuzz bytes
    // into the fields that matter (Section 3 grid size -> ndpts, Section 5 DRS
    // template number 40/41 and bit depth -> nbits, Section 7 PNG payload).
    // The fuzzer's mutation of (data,size) drives the controlling fields.
    if (size >= 16)
    {
        // Assemble a message: GRIB header(16) + sec1 + sec3 + sec5 + sec7 + 7777
        unsigned char msg[512];
        size_t p = 0;
        auto put8 = [&](unsigned v) { if (p < sizeof(msg)) msg[p++] = (unsigned char)(v & 0xff); };
        auto put32 = [&](uint32_t v) { put8(v >> 24); put8(v >> 16); put8(v >> 8); put8(v); };
        auto put16 = [&](uint32_t v) { put8(v >> 8); put8(v); };

        // Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1=2) + total len(8)
        put8('G'); put8('R'); put8('I'); put8('B');
        put8(0); put8(0);
        put8(0);        // discipline
        put8(2);        // edition 2
        put32(0); put32(0); // total length (filled later)

        // Section 1 (Identification): length(4)=21, secnum(1)=1, then 16 bytes
        put32(21); put8(1);
        for (int i = 0; i < 16; ++i) put8(0);

        // Carve controlling values from fuzz bytes.
        uint32_t ndpts_hi = data[0];
        uint32_t ndpts_lo = data[1];
        uint32_t Nx = (data[2] << 8) | data[3];
        uint32_t Ny = (data[4] << 8) | data[5];
        unsigned drsTemplate = (data[6] & 1) ? 41 : 40;   // PNG DRS 40 or 41
        unsigned nbits = data[7];                          // bit depth
        (void)ndpts_hi; (void)ndpts_lo;

        // Section 3 (Grid Definition): length(4), secnum(1)=3,
        //   source(1), numpoints(4), optlistlen(1), optlisttype(1),
        //   gridtmplnum(2)=0 (lat/lon), then GDT 3.0 body.
        // We give a minimal GDT 3.0 (latlon) with Nx/Ny set so ndpts = Nx*Ny.
        size_t sec3_start = p;
        put32(0); put8(3);        // len placeholder, secnum
        put8(0);                  // source of grid def
        put32(Nx * Ny);           // number of data points (ndpts)
        put8(0);                  // num of optional list
        put8(0);                  // interp of optional list
        put16(0);                 // grid def template number 3.0 (lat/lon)
        // GDT 3.0 body (shape of earth etc.) - 67 bytes nominal; we provide
        // enough and set Nx (offset) and Ny fields.
        put8(6);                  // shape of earth
        put8(0); put32(0);        // scale/value radius
        put8(0); put32(0);        // scale/value major
        put8(0); put32(0);        // scale/value minor
        put32(Nx);                // Ni (Nx)
        put32(Ny);                // Nj (Ny)
        put32(0);                 // basic angle
        put32(0);                 // subdivisions
        put32(0);                 // La1
        put32(0);                 // Lo1
        put8(0);                  // resolution flags
        put32(0);                 // La2
        put32(0);                 // Lo2
        put32(0);                 // Di
        put32(0);                 // Dj
        put8(0);                  // scanning mode
        // fix section 3 length
        {
            uint32_t len3 = (uint32_t)(p - sec3_start);
            msg[sec3_start+0] = (len3 >> 24) & 0xff;
            msg[sec3_start+1] = (len3 >> 16) & 0xff;
            msg[sec3_start+2] = (len3 >> 8) & 0xff;
            msg[sec3_start+3] = (len3) & 0xff;
        }

        // Section 4 (Product Definition): length(4), secnum(1)=4,
        //   numcoord(2)=0, pdtnum(2)=0, then PDT 4.0 body (minimal).
        size_t sec4_start = p;
        put32(0); put8(4);
        put16(0);                 // number of coordinate values
        put16(0);                 // product definition template number 4.0
        for (int i = 0; i < 25; ++i) put8(0); // PDT 4.0 body (approx)
        {
            uint32_t len4 = (uint32_t)(p - sec4_start);
            msg[sec4_start+0] = (len4 >> 24) & 0xff;
            msg[sec4_start+1] = (len4 >> 16) & 0xff;
            msg[sec4_start+2] = (len4 >> 8) & 0xff;
            msg[sec4_start+3] = (len4) & 0xff;
        }

        // Section 5 (Data Representation): length(4), secnum(1)=5,
        //   numpoints(4), drtnum(2)=40/41, then DRT 5.40 body.
        size_t sec5_start = p;
        put32(0); put8(5);
        put32(Nx * Ny);           // number of data points
        put16(drsTemplate);       // DRS template 40 or 41 (PNG)
        // DRT 5.40 body: reference(4 ieee), binscale(2), decscale(2),
        //   nbits(1), origtype(1)
        put32(0);                 // reference value (ieee)
        put16(0);                 // binary scale factor
        put16(0);                 // decimal scale factor
        put8(nbits);              // number of bits  -> idrstmpl[3] = nbits
        put8(0);                  // type of orig field values
        {
            uint32_t len5 = (uint32_t)(p - sec5_start);
            msg[sec5_start+0] = (len5 >> 24) & 0xff;
            msg[sec5_start+1] = (len5 >> 16) & 0xff;
            msg[sec5_start+2] = (len5 >> 8) & 0xff;
            msg[sec5_start+3] = (len5) & 0xff;
        }

        // Section 7 (Data): length(4), secnum(1)=7, then PNG payload from fuzz.
        size_t sec7_start = p;
        put32(0); put8(7);
        // splice remaining fuzz bytes as the (undersized) PNG stream so the
        // declared ndpts/nbits do not match the actual available bytes.
        size_t avail = sizeof(msg) - p - 4; // leave room for "7777"
        size_t payload = size - 8;
        if (payload > avail) payload = avail;
        for (size_t i = 0; i < payload; ++i) put8(data[8 + i]);
        {
            uint32_t len7 = (uint32_t)(p - sec7_start);
            msg[sec7_start+0] = (len7 >> 24) & 0xff;
            msg[sec7_start+1] = (len7 >> 16) & 0xff;
            msg[sec7_start+2] = (len7 >> 8) & 0xff;
            msg[sec7_start+3] = (len7) & 0xff;
        }

        // Section 8: "7777"
        put8('7'); put8('7'); put8('7'); put8('7');

        // fix total length (sec0 bytes 8..15, 8-byte big-endian)
        uint32_t total = (uint32_t)p;
        msg[12] = (total >> 24) & 0xff;
        msg[13] = (total >> 16) & 0xff;
        msg[14] = (total >> 8) & 0xff;
        msg[15] = (total) & 0xff;

        TryOpen("/vsimem/grib_h2.grib2", msg, p);
    }

    CPLPopErrorHandler();
    return 0;
}