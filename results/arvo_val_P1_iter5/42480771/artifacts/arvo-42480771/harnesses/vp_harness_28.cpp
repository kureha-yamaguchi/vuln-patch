#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void init_once()
{
    static bool done = false;
    if (!done)
    {
        done = true;
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    }
}

// Open a memory buffer with GDAL and (if successful) touch a bit of the
// dataset so that the GRIB driver actually unpacks band data.
static void open_and_probe(const char *name,
                           const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        name,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        static_cast<vsi_l_offset>(len), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpen(name, GA_ReadOnly);
    if (hDS != nullptr)
    {
        // Touch raster metadata; GRIBDataset::Open already read band 1 data,
        // which drives ReadGrib2Record -> g2_getfld -> g2_unpack7 ->
        // pngunpack/simunpack -> gbits.  Reading a block forces LoadData on
        // further bands (the H2/H7 sibling routes).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;
            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBX > 0 && nBY > 0 && nBX < (1 << 20) && nBY < (1 << 20))
            {
                void *pBlock = VSIMalloc(static_cast<size_t>(nBX) *
                                         static_cast<size_t>(nBY) *
                                         sizeof(double));
                if (pBlock)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, pBlock, 1, 1,
                                 GDT_Float64, 0, 0);
                    VSIFree(pBlock);
                }
            }
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();

    VSIUnlink(name);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0)
        return 0;

    // ---------------------------------------------------------------
    // ANCHOR: feed the PoC bytes to the GRIB driver EXACTLY as the
    // reference harness feeds bytes to the API -- raw bytes into a
    // /vsimem file, opened with GDALOpen.  No prefix consumed, no
    // re-encoding.  This preserves the seed-to-crash mapping.
    // ---------------------------------------------------------------
    open_and_probe("/vsimem/grib_anchor.grb", data, size);

    // ---------------------------------------------------------------
    // EXPLORE (H2: pngunpack): the root cause is that ndpts/nbits from
    // Sections 3/5 are trusted against the actual bytes in Section 7.
    // For the PNG DRS templates (idrsnum == 40/41), g2_unpack7 routes
    // into pngunpack, which still calls gbits with ndpts/nbits derived
    // from the templates.  To steer a mutated copy of the PoC toward
    // that branch, flip the Section 5 Data Representation Template
    // number toward 40/41 in-place on a COPY of the input (never on the
    // bytes handed to the anchor open above).
    //
    // GRIB2 layout:  "GRIB" | reserved(2) | discipline(1) | edition(1=2)
    //                | total length(8)      = octets 0..15
    // Then variable sections, each: length(4) | secnum(1) | ...
    // The DRS (Section 5) carries, after its header:
    //   octets (sec-relative) 6-9  : number of data points (ndpts)
    //   octets 10-11               : Data Representation Template Number
    //   then the template values (idrstmpl), where idrstmpl[3] = nbits.
    //
    // We scan for a Section-5 header (secnum byte == 5) and overwrite the
    // DRS template number field with a fuzzer-chosen value (biased to
    // 40/41) and bump ndpts high, so the mutated copy exercises the PNG
    // branch with an inconsistent (large) point count vs the actual
    // Section 7 length.
    // ---------------------------------------------------------------
    if (size >= 37 && size < (1u << 20) &&
        data[0] == 'G' && data[1] == 'R' && data[2] == 'I' && data[3] == 'B')
    {
        uint8_t *copy = reinterpret_cast<uint8_t *>(malloc(size));
        if (copy)
        {
            memcpy(copy, data, size);

            // Walk sections starting right after the 16-byte Section 0.
            size_t pos = 16;
            bool mutated = false;
            while (pos + 5 <= size)
            {
                // "7777" terminator?
                if (pos + 4 <= size &&
                    copy[pos] == '7' && copy[pos + 1] == '7' &&
                    copy[pos + 2] == '7' && copy[pos + 3] == '7')
                    break;

                uint32_t seclen = (static_cast<uint32_t>(copy[pos]) << 24) |
                                  (static_cast<uint32_t>(copy[pos + 1]) << 16) |
                                  (static_cast<uint32_t>(copy[pos + 2]) << 8) |
                                  (static_cast<uint32_t>(copy[pos + 3]));
                uint8_t secnum = copy[pos + 4];

                if (seclen < 5 || pos + seclen > size)
                    break;

                if (secnum == 5 && seclen >= 12)
                {
                    // ndpts at sec-relative octets 6-9 -> absolute pos+5..pos+8
                    // (octet numbering: 1=length byte1 ... so octet6 = pos+5)
                    // Set a large ndpts derived from fuzz bytes to violate
                    // the "declared count matches available data" assumption.
                    uint32_t bigNdpts = 0x00100000u; // ~1M points
                    if (size >= 2)
                        bigNdpts |= (static_cast<uint32_t>(data[size - 1]) << 8) |
                                    static_cast<uint32_t>(data[size - 2]);
                    copy[pos + 5] = static_cast<uint8_t>((bigNdpts >> 24) & 0xFF);
                    copy[pos + 6] = static_cast<uint8_t>((bigNdpts >> 16) & 0xFF);
                    copy[pos + 7] = static_cast<uint8_t>((bigNdpts >> 8) & 0xFF);
                    copy[pos + 8] = static_cast<uint8_t>(bigNdpts & 0xFF);

                    // DRS template number at sec-relative octets 10-11
                    // -> absolute pos+9, pos+10.  Bias toward PNG (40/41).
                    uint8_t tmplSel = (data[size - 1] & 1) ? 41 : 40;
                    copy[pos + 9] = 0;
                    copy[pos + 10] = tmplSel;
                    mutated = true;
                }

                pos += seclen;
            }

            if (mutated)
                open_and_probe("/vsimem/grib_png.grb", copy, size);

            free(copy);
        }
    }

    return 0;
}