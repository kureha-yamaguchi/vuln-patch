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

// H6: autodetect dispatch route into hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse. We keep the reference harness's exact byte-to-API mapping
// for the main input (raw bytes straight into mem_open, then
// tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT)), so the recorded PoC still
// reaches the crash site during autodetection on the vulnerable build.
//
// New route added for the FIXED build: once a filesystem successfully opens,
// we drive the SAME parsed catalog B-tree state through directory enumeration
// via tsk_fs_dir_open_meta (which for HFS calls hfs_dir_open_meta ->
// hfs_cat_traverse, the H3 sibling consumer of the same unchecked record
// offset / key length array), and we exercise tsk_fs_path2inum which reaches
// hfs_cat_get_record_offset -> hfs_cat_traverse (the H2 consumer). Both of
// these drive the same nodesize-trusting traversal through call paths the
// reference harness (fls only) does not uniquely stress, and the oracle below
// cross-checks two independent directory-size views of the root.

static void walk_dir_recursive(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
    if (depth > 6)
        return;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir == nullptr)
        return;

    size_t n = tsk_fs_dir_getsize(dir);

    // Oracle: tsk_fs_dir_getsize must agree with the number of entries actually
    // retrievable by index. Any correct implementation returns NULL for
    // indices >= getsize() and a non-NULL file for indices < getsize(). A
    // disagreement means the directory count and the entry array are out of
    // sync -- exactly the class of inconsistency that trusting unchecked node
    // record offsets can produce without tripping a sanitizer.
    for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr) {
            fprintf(stderr,
                "[oracle:dirsize] tsk_fs_dir_get returned NULL for index %zu "
                "but getsize reported %zu entries\n", i, n);
            std::abort();
        }

        // Recurse into subdirectories (distinct from root enumeration), which
        // re-enters the catalog traversal at other CNIDs.
        if (f->name != nullptr && f->meta != nullptr &&
            f->meta->type == TSK_FS_META_TYPE_DIR) {
            const char *nm = f->name->name;
            if (nm != nullptr && nm[0] != '\0' &&
                strcmp(nm, ".") != 0 && strcmp(nm, "..") != 0) {
                TSK_INUM_T child = f->name->meta_addr;
                if (child != inum && child != 0)
                    walk_dir_recursive(fs, child, depth + 1);
            }
        }

        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: raw bytes
    // become the in-memory image, autodetect picks the FS type. This is what
    // makes the recorded PoC a valid seed and keeps the anchored crash path
    // intact on the vulnerable build.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs == nullptr) {
        img->close(img);
        return 0;
    }

    // -------- New routes beyond the reference harness (fls-only) ----------

    // Route A: directory metadata open on the root inum. For HFS this drives
    // hfs_dir_open_meta -> hfs_cat_traverse (H3 sibling consumer) using the
    // same catalog header / nodesize-sized node buffer and the same unchecked
    // record-offset array.
    walk_dir_recursive(fs, fs->root_inum, 0);

    // Route B: path resolution, which for HFS reaches hfs_cat_get_record_offset
    // -> hfs_cat_traverse (H2 consumer) along a catalog-lookup code path that
    // the fls walk does not exercise. Drive a few paths; the key lookups walk
    // the same B-tree nodes and trust the same record offsets / key lengths.
    {
        TSK_INUM_T result = 0;
        tsk_fs_path2inum(fs, "/", &result, nullptr);
        tsk_fs_path2inum(fs, "/a", &result, nullptr);

        // Also derive one path fragment from the fuzz bytes so mutation can
        // steer the catalog key comparison toward unusual records without
        // re-encoding the main image bytes.
        if (size > 0) {
            char pbuf[32];
            size_t plen = size < 16 ? size : 16;
            pbuf[0] = '/';
            size_t j = 1;
            for (size_t i = 0; i < plen && j < sizeof(pbuf) - 1; ++i) {
                unsigned char c = data[i];
                // keep it a plausible single path component
                if (c == '/' || c == '\0')
                    c = '_';
                pbuf[j++] = (char)c;
            }
            pbuf[j] = '\0';
            tsk_fs_path2inum(fs, pbuf, &result, nullptr);
        }
    }

    fs->close(fs);
    img->close(img);
    return 0;
}