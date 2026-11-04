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

#include <cstdio>
#include <cstdlib>
#include <cstring>

// This harness probes the SAME root cause as the recorded
// heap-buffer-overflow in hfs_cat_traverse (reached via hfs_open ->
// hfs_find_highest_inum), but it refuses to re-walk the already-known
// crash path. The root cause is that hfs_cat_traverse trusts
// catalog_header.nodesize to size its 'node' buffer while then reading
// fields at node-relative offsets derived from totalNodes / rootNode /
// record offsets that are NOT validated against that same allocation.
//
// Instead of only forcing the autodetect path that the reference target
// already drives, we:
//   (1) EXPLORE first: drive the SAME parsed image bytes into a set of
//       other public filesystem openers and, on success, exercise
//       directory / metadata traversal (hfs_dir_open_meta, the catalog
//       B-tree walkers hfs_cat_get_record_offset) through the generic
//       TSK_FS_DIR / TSK_FS_FILE public API. These are distinct entry
//       paths into the same hfs catalog-traversal region and give the
//       fault a different stack if it fires.
//   (2) ANCHOR last: open the image with the explicit HFS type so the
//       recorded PoC still reaches hfs_open -> hfs_find_highest_inum ->
//       hfs_cat_traverse. This keeps the PoC a valid seed.
//
// We ALSO install a metamorphic oracle that no sanitizer performs: for a
// successfully opened HFS filesystem, root_inum must lie within the
// [first_inum, last_inum] range the opener computed. hfs_find_highest_inum
// (the frame directly above the crash) is what fills last_inum; if a
// future fix merely suppresses the overflow symptom without restoring a
// sane highest-inum value, that inconsistency becomes observable here.

static void explore_dir_walk(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;

    // Metamorphic / consistency oracle on the inum bookkeeping that
    // hfs_find_highest_inum feeds. Any correct opener keeps
    // first_inum <= root_inum <= last_inum.
    if (fs->last_inum >= fs->first_inum) {
        if (fs->root_inum < fs->first_inum || fs->root_inum > fs->last_inum) {
            fprintf(stderr,
                "[oracle:hfs_inum_range] root_inum=%" PRIuINUM
                " out of [first=%" PRIuINUM ", last=%" PRIuINUM "]\n",
                fs->root_inum, fs->first_inum, fs->last_inum);
            std::abort();
        }
    } else {
        // last_inum < first_inum is itself a broken range that
        // hfs_find_highest_inum should never produce.
        fprintf(stderr,
            "[oracle:hfs_inum_order] last_inum=%" PRIuINUM
            " < first_inum=%" PRIuINUM "\n",
            fs->last_inum, fs->first_inum);
        std::abort();
    }

    // Drive the catalog B-tree traversal via the directory-open path
    // (hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse),
    // a sibling route into the crash region distinct from the
    // highest-inum discovery path used at open time.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound the walk so we don't time out on huge/looping catalogs.
        if (n > 2048)
            n = 2048;
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f == nullptr)
                continue;
            // Touch metadata the way fls would, exercising attr walking.
            if (f->meta != nullptr) {
                int na = tsk_fs_file_attr_getsize(f);
                if (na > 64)
                    na = 64;
                for (int a = 0; a < na; ++a) {
                    (void) tsk_fs_file_attr_get_idx(f, a);
                }
            }
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
    }

    // Also drive metadata open directly for a spread of inums near the
    // reported range; this routes back into the catalog traversal via
    // hfs_cat_get_record_offset for arbitrary needles.
    TSK_INUM_T base = fs->first_inum;
    for (int k = 0; k < 8; ++k) {
        TSK_INUM_T want = base + (TSK_INUM_T) k;
        if (fs->last_inum >= fs->first_inum && want > fs->last_inum)
            break;
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, want);
        if (mf != nullptr)
            tsk_fs_file_close(mf);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64)
        return 0;

    // Same bytes-to-API mapping as the reference harness: the raw buffer
    // IS the disk image. No length prefix, no re-encoding.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Pick an exploration offset from the first bytes so mutations can
    // reach the HFS-wrapper re-open path with varied embedded offsets,
    // but keep 0 in the mix (that's what the PoC uses).
    TSK_OFF_T alt_off = (TSK_OFF_T)(data[0] & 0x0f) * 512;

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // Try the HFS opener in non-anchored configurations first. These run
    // to completion on the fixed build and, on the vulnerable build, may
    // surface the overflow along a DIFFERENT stack (different offset, or
    // through the directory-walk oracle) before the anchored call fires.

    {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, alt_off, TSK_FS_TYPE_HFS_DETECT);
        if (fs != nullptr) {
            explore_dir_walk(fs);
            fs->close(fs);
        }
    }

    // Try autodetect at a secondary offset (exercises the opener dispatch
    // table and re-entrant hfs_open for wrapped volumes).
    if (alt_off != 0) {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs != nullptr) {
            explore_dir_walk(fs);
            fs->close(fs);
        }
    }

    // ---- ANCHOR --------------------------------------------------------
    // Explicit HFS at offset 0: this is the path the recorded PoC was
    // shaped for, reaching hfs_open -> hfs_find_highest_inum ->
    // hfs_cat_traverse. We still run the oracle/dir-walk on success so a
    // symptom-only fix is caught here too.
    {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
        if (fs != nullptr) {
            explore_dir_walk(fs);
            fs->close(fs);
        }
    }

    img->close(img);
    return 0;
}