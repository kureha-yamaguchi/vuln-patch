// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4 harness: HFS-wrapped HFS+ recursion route.
//
// The reference harness feeds (data, size) straight to tsk_fs_open_img with
// FSTYPE and then runs tsk_fs_fls.  We keep that exact byte-to-API mapping as
// the anchor so the recorded PoC still reaches hfs_cat_traverse, but we also
// drive the *same bytes* through a DIFFERENT public route into the region:
// instead of (or in addition to) the generic fls walk, we exercise the
// directory-enumeration path (tsk_fs_dir_open_meta / tsk_fs_dir_get) and the
// path2inum-style metadata lookup, which call hfs_dir_open_meta ->
// hfs_cat_traverse through a separate callback the fix may not have hardened.
//
// The first bytes of the input select the FS type / open offset, so that
// libFuzzer's mutations can push the open through the HFS autodetect dispatch
// and the HFS-wrapper recursion branch (drEmbedSigWord == HFS+), while the
// unmodified PoC (FSTYPE detect, offset 0) still hits the original site.

static void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T addr) {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
    if (dir == nullptr)
        return;
    size_t n = tsk_fs_dir_getsize(dir);
    // Bound the work so the fuzzer stays fast.
    if (n > 2048)
        n = 2048;
    for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr)
            continue;
        // Touch attributes to drive the metadata/catalog parsing path.
        int na = tsk_fs_file_attr_getsize(f);
        if (na < 0)
            na = 0;
        if (na > 8)
            na = 8;
        for (int a = 0; a < na; ++a) {
            (void) tsk_fs_file_attr_get_idx(f, a);
        }
        tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Carve a route selector from the first byte, then hand the FULL buffer to
    // the image (do NOT consume a prefix from the bytes the FS parser reads --
    // mem_open must see the exact PoC bytes so the anchor still fires).
    uint8_t selector = data[0];

    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Candidate FS types to try opening with.  DETECT is the PoC's own route
    // (autodetect dispatch -> hfs_open -> HFS-wrapper recursion -> inner
    // catalog traversal).  HFS_DETECT drives hfs_open directly, a distinct
    // public entry into the same region.
    TSK_FS_TYPE_ENUM ftype;
    switch (selector & 0x03) {
        case 0:  ftype = TSK_FS_TYPE_DETECT;     break;
        case 1:  ftype = TSK_FS_TYPE_HFS_DETECT; break;
        case 2:  ftype = TSK_FS_TYPE_HFS;        break;
        default: ftype = TSK_FS_TYPE_DETECT;     break;
    }

    // Open offset: usually 0 (so the PoC reproduces), but let the fuzzer push a
    // nonzero offset so the wrapper-recursion arithmetic lands the inner
    // volume header somewhere inside the attacker-controlled bytes.
    TSK_OFF_T offset = 0;
    if (selector & 0x04) {
        // Small, in-range offset candidates derived from more bytes.
        if (size >= 3) {
            offset = ((TSK_OFF_T)data[1] | ((TSK_OFF_T)data[2] << 8)) * 512;
        }
    }

    TSK_FS_INFO *fs = tsk_fs_open_img(img, offset, ftype);

    // If that particular combination did not open, fall back to the exact
    // reference mapping so the recorded PoC still drives the anchor.
    if (fs == nullptr && (ftype != TSK_FS_TYPE_DETECT || offset != 0)) {
        fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    }

    if (fs != nullptr) {
        // NEW ROUTE: enumerate the root directory via the directory-open API,
        // reaching hfs_dir_open_meta -> hfs_cat_traverse with its own callback.
        explore_dir(fs, fs->root_inum);

        // Also drive a metadata lookup by inode, which opens metadata through
        // the catalog traversal on a different path.
        {
            TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
            if (mf != nullptr)
                tsk_fs_file_close(mf);
        }

        // A path-based lookup drives tsk_fs_path2inum, which walks the catalog
        // (hfs_cat_get_record_offset -> hfs_cat_traverse) -- yet another route.
        {
            TSK_INUM_T out = 0;
            (void) tsk_fs_path2inum(fs, "/", &out, nullptr);
        }

        // Keep the original generic walk as the anchoring behaviour so the PoC
        // still reproduces the known site when the directory path does not.
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}