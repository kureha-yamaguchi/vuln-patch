#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdlib>
#include <cstring>

// HFS+ volume header signatures (from tsk_hfs.h):
//   HFS_VH_SIG_HFSPLUS 0x482b ('H+')
//   HFS_VH_SIG_HFSX    0x4858 ('HX')
// The volume header lives at byte offset HFS_VH_OFF (1024) within the volume.

static void init_once() {
    static bool inited = false;
    if (!inited) {
        inited = true;
        // Ensure verbose is off for speed.
        tsk_verbose = 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    // We need at least enough bytes to place a volume header at offset 1024
    // plus a couple of fields. Keep the minimum modest so the PoC (5140 bytes)
    // and its mutations all pass through.
    const size_t kVhOff = 1024;               // HFS_VH_OFF
    const size_t kMinNeeded = kVhOff + 16;
    if (size < kMinNeeded)
        return 0;

    // Build our own image buffer: copy the fuzz bytes, then splice a fixed
    // HFS+ signature into the volume-header slot so the HFS branch of the
    // autodetect loop fires. Everything else (including the catalog B-tree
    // header: nodesize / rootNode / totalNodes, and the catalog node bodies
    // with their record-offset arrays) stays fuzzer-owned.
    uint8_t *buf = (uint8_t *)malloc(size);
    if (buf == nullptr)
        return 0;
    memcpy(buf, data, size);

    // Carve a 1-byte selector from the input to let the fuzzer alternate
    // between the plain HFS+ signature and the HFSX signature, exercising
    // slightly different acceptance paths in hfs_open while still landing in
    // hfs_find_highest_inum -> hfs_cat_traverse.
    uint8_t sig_sel = buf[0];
    uint16_t sig = (sig_sel & 1) ? 0x4858 /*HFSX*/ : 0x482b /*HFS+*/;

    // signature is the first field of hfs_plus_vh, big-endian on disk.
    buf[kVhOff + 0] = (uint8_t)(sig >> 8);
    buf[kVhOff + 1] = (uint8_t)(sig & 0xff);

    // version follows signature (2 bytes). For HFS+ it's 4, for HFSX it's 5.
    // tsk_fs_guessu16 only checks the signature so version is not strictly
    // required, but set a plausible value to clear more of hfs_open's checks.
    buf[kVhOff + 2] = 0x00;
    buf[kVhOff + 3] = (sig_sel & 1) ? 0x05 : 0x04;

    // The remaining volume-header fields (attributes, blockSize, catalog fork
    // descriptor etc.) are all left exactly as the fuzzer produced them. Those
    // fields ultimately drive hfs->catalog_header.{nodesize,rootNode,
    // totalNodes} and the catalog attribute extents that hfs_cat_traverse
    // reads from -- i.e. precisely the controlling fields of the root cause.
    // We deliberately do NOT clamp them.

    TSK_IMG_INFO *img = mem_open(buf, size);
    if (img == nullptr) {
        free(buf);
        return 0;
    }

    // ROUTE: autodetect dispatch (H6). This funnels any superficially
    // HFS-matching image into hfs_open during the FS_OPENERS loop, which calls
    // hfs_find_highest_inum -> hfs_cat_traverse before returning.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // DISTINCT ROUTE past the open: instead of the reference harness's
        // recursive tsk_fs_fls walk, drive directory enumeration directly via
        // tsk_fs_dir_open_meta on the root inode. For HFS this reaches
        // hfs_dir_open_meta, which itself calls hfs_cat_traverse with its own
        // callback and the same record-offset arithmetic (sibling path H3/H2),
        // exercising the unchecked nodesize/offset assumption on catalog
        // lookups rather than the highest-inum scan.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Cap iteration so pathological directories don't stall the fuzzer.
            if (n > 4096) n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr) {
                    // Touch metadata to force attribute/catalog reads.
                    int acnt = tsk_fs_file_attr_getsize(f);
                    if (acnt > 64) acnt = 64;
                    for (int a = 0; a < acnt; ++a) {
                        (void)tsk_fs_file_attr_get_idx(f, a);
                    }
                    tsk_fs_file_close(f);
                }
            }
            tsk_fs_dir_close(dir);
        }

        fs->close(fs);
    }

    img->close(img);
    free(buf);
    return 0;
}