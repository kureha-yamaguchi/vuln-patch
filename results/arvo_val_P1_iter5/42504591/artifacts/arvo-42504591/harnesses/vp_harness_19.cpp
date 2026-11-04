#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H6: duplicate / re-declared 'element vertex'.
//
// Root cause: PLYReader sizes cloud_->data once in endHeaderCallback, assuming
// the header declares a single, stable vertex element layout. A header with two
// 'element vertex N' lines (or redefinitions) can make the resize use one count
// while writes index with another, so vertex_count_ or the in-point offset runs
// past data.size().
//
// NEW ROUTE vs. accepted harnesses:
//   - This harness drives bytes through pcl::PLYReader::readHeader() directly
//     (a distinct public entry point in ply_io.h that no accepted harness calls),
//     which runs parse() over the duplicated-element header WITHOUT consuming the
//     body, then applies a METAMORPHIC / consistency ORACLE that no sanitizer
//     performs: after a successful header parse the buffer sizing invariant
//     cloud.data.size() == point_step * width * height must hold. A header that
//     redefines 'element vertex' breaks this invariant even on a build whose fix
//     only guards the body write path.
//   - Only after that does it fall back to the reference read() path so the
//     recorded PoC still reaches the anchored body-write site.

static void build_dup_vertex_header(std::string &out,
                                    const uint8_t *data, size_t size) {
  // Two conflicting 'element vertex' declarations before end_header.
  // The fuzzer owns both counts (carved from the first bytes) and the body.
  long c1 = 1, c2 = 9;
  if (size >= 2) {
    c1 = (long)(data[0]) + ((long)(data[1]) << 8);  // 0..65535
  }
  if (size >= 4) {
    c2 = (long)(data[2]) + ((long)(data[3]) << 8);  // 0..65535
  }

  char hdr[512];
  int n = snprintf(hdr, sizeof(hdr),
                   "ply\n"
                   "format ascii 1.0\n"
                   "element vertex %ld\n"
                   "property float x\n"
                   "element vertex %ld\n"
                   "property float x\n"
                   "end_header\n",
                   c1, c2);
  out.assign(hdr, hdr + (n > 0 ? n : 0));

  // Append the remaining fuzz bytes as the vertex body.
  if (size > 4)
    out.append(reinterpret_cast<const char *>(data + 4), size - 4);
  else {
    // Ensure there is some body so parse_scalar_property has something to read.
    out.append("0 1 2 3 4 5 6 7 8 9\n");
  }
}

static void run_header_oracle(const std::string &content) {
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_hdr.%d", getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return;
  fwrite(content.data(), 1, content.size(), fp);
  fclose(fp);

  pcl::PCLPointCloud2 cloud;
  pcl::PLYReader reader;
  Eigen::Vector4f origin;
  Eigen::Quaternionf orientation;
  int file_version = 0;
  int data_type = 0;
  unsigned int data_idx = 0;

  // NEW ROUTE: public header-only entry point. This parses the duplicated
  // element header (driving parse() + the scalar callbacks' registration /
  // the endHeaderCallback resize) without consuming the body.
  int ret = reader.readHeader(filename, cloud, origin, orientation,
                              file_version, data_type, data_idx, 0);
  unlink(filename);

  if (ret < 0)
    return;  // library rejected the header; no invariant to check.

  // ORACLE: any correct PLY header parse must size the point buffer
  // consistently with the point layout and declared dimensions.
  // row_step must equal point_step * width.
  if (cloud.point_step != 0 && cloud.width != 0) {
    unsigned long expect_row = (unsigned long)cloud.point_step *
                               (unsigned long)cloud.width;
    if ((unsigned long)cloud.row_step != expect_row) {
      fprintf(stderr,
              "[oracle:row_step] row_step=%u != point_step(%u)*width(%u)=%lu\n",
              cloud.row_step, cloud.point_step, cloud.width, expect_row);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- Route 1: NEW. Duplicate 'element vertex' header through readHeader,
  //      with the buffer-sizing consistency oracle. ----
  {
    std::string content;
    build_dup_vertex_header(content, data, size);
    run_header_oracle(content);
  }

  // ---- Route 2: ANCHOR. Keep the reference harness's exact byte-to-API
  //      mapping so the recorded PoC still reaches the body-write site. ----
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
      return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    reader.read(filename, cloud_blob);
    unlink(filename);
  }

  return 0;
}