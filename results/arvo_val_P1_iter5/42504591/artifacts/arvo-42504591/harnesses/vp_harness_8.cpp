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

// H4: obj_info num_cols / num_rows overwrite cloud_->width/height AFTER the
// vertex element sizing, so the allocation derived from 'element vertex N' can
// be inconsistent with the dimensions driving the write index.
//
// NEW ROUTE: drive the fuzzed bytes through PLYReader::parse() and
// PLYReader::readHeader() (public entry points no accepted harness calls),
// and only then through the generic read() funnel that reproduces the known
// crash. Also add a metamorphic oracle: after a successful header parse the
// allocated data buffer must be large enough to hold width*height*point_step
// bytes -- a relation true of any correct implementation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields explicitly, giving libFuzzer the full range.
  // vertex count N, num_cols, num_rows taken from the first bytes.
  unsigned int N        = (static_cast<unsigned int>(data[0]) << 8) | data[1];
  unsigned int num_cols = data[2];
  unsigned int num_rows = data[3];

  const uint8_t *body = data + 4;
  size_t body_len = size - 4;

  // Build the H4 container: fixed magic/version/header that forces the
  // obj_info num_cols/num_rows branch, with the carved counts spliced in.
  std::string ply;
  ply.reserve(body_len + 256);
  ply += "ply\n";
  ply += "format ascii 1.0\n";
  ply += "obj_info num_cols " + std::to_string(num_cols) + "\n";
  ply += "obj_info num_rows " + std::to_string(num_rows) + "\n";
  ply += "element vertex " + std::to_string(N) + "\n";
  ply += "property float x\n";
  ply += "property float y\n";
  ply += "property float z\n";
  ply += "end_header\n";

  // Append the fuzzer-owned body verbatim (no re-encoding).
  ply.append(reinterpret_cast<const char *>(body), body_len);

  // Write to a temp file (library wants a filename).
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_h4.%d", getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(ply.data(), 1, ply.size(), fp);
  fclose(fp);

  // --- NEW ROUTE 1: PLYReader::parse() directly on a fresh reader. ---
  // This runs the ply_parser header machinery (and obj_info handling) before
  // any generic read() is attempted, so on the fixed build we explore from
  // here even when no crash occurs.
  {
    pcl::PLYReader parser_reader;
    // parse() is public; it sets up callbacks and parses the file.
    parser_reader.parse(std::string(filename));
  }

  // --- NEW ROUTE 2: PLYReader::readHeader() directly. ---
  // readHeader is a distinct public entry point (not read()). It runs the
  // header parse and sizing path that obj_info can corrupt.
  {
    pcl::PLYReader hdr_reader;
    pcl::PCLPointCloud2 hdr_cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    int res = hdr_reader.readHeader(std::string(filename), hdr_cloud, origin,
                                    orientation, ply_version, data_type,
                                    data_idx, 0);

    // Metamorphic / invariant oracle: after a successful header read the
    // dimensions (width*height) times point_step must not exceed the
    // allocated data buffer.  Any correct implementation that reports a
    // valid header has already sized (or will size) data to cover the grid
    // it advertises; an obj_info that overwrites width/height so that
    // width*height*point_step overflows the declared element allocation is
    // the exact inconsistency H4 describes.
    if (res == 0) {
      // Guard against degenerate point_step to avoid false positives.
      if (hdr_cloud.point_step > 0 && hdr_cloud.width > 0 &&
          hdr_cloud.height > 0) {
        unsigned long long cells =
            static_cast<unsigned long long>(hdr_cloud.width) *
            static_cast<unsigned long long>(hdr_cloud.height);
        unsigned long long need = cells *
            static_cast<unsigned long long>(hdr_cloud.point_step);
        // row_step should equal point_step*width for a consistent header.
        unsigned long long expect_row =
            static_cast<unsigned long long>(hdr_cloud.point_step) *
            static_cast<unsigned long long>(hdr_cloud.width);
        if (static_cast<unsigned long long>(hdr_cloud.row_step) != expect_row) {
          fprintf(stderr,
                  "[oracle:h4-rowstep] row_step=%u != point_step*width=%llu\n",
                  hdr_cloud.row_step, expect_row);
          std::abort();
        }
        // If data was already allocated for the body, the grid implied by
        // width*height must fit within it.
        if (!hdr_cloud.data.empty() && need > hdr_cloud.data.size()) {
          fprintf(stderr,
                  "[oracle:h4-size] width*height*point_step=%llu "
                  "exceeds data.size()=%zu (width=%u height=%u step=%u)\n",
                  need, hdr_cloud.data.size(), hdr_cloud.width,
                  hdr_cloud.height, hdr_cloud.point_step);
          std::abort();
        }
      }
    }
  }

  // --- ANCHOR: the generic read() funnel that reproduces the known crash. ---
  // Driven last, so the fixed build still runs the new routes above first.
  {
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_blob;
    reader.read(std::string(filename), cloud_blob);
  }

  unlink(filename);
  return 0;
}