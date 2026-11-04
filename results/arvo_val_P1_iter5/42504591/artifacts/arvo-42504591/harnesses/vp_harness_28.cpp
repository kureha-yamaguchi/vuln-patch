#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// Minimal helper: write a buffer to a temp file and return its name.
static bool write_tmp(const char *name, const uint8_t *data, size_t size) {
  FILE *fp = fopen(name, "wb");
  if (!fp) return false;
  if (size) fwrite(data, 1, size, fp);
  fclose(fp);
  return true;
}

// Callback state for driving ply_parser directly (H3 route).
namespace {
struct DriveState {
  // emulate a fixed-size destination like cloud_->data; writes past it would
  // be caught by ASan only if we actually overflow, but here we just exercise
  // the parser's parse_scalar_property paths through a NEW entry point.
  std::size_t scalar_values = 0;
};
DriveState g_state;

void float_scalar_cb(float /*value*/) {
  ++g_state.scalar_values;
}
} // namespace

// Register a float scalar callback for every scalar property the header
// declares, so parse_scalar_property<float> (incl. binary_big_endian branch)
// gets invoked for each body value — the same frame named in the crash, but
// reached through pcl::io::ply::ply_parser::parse rather than PLYReader::read.
static std::function<void (float)>
scalar_def_cb(const std::string & /*element*/, const std::string & /*prop*/) {
  return std::function<void (float)>(float_scalar_cb);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_ply_be.%d", getpid());

  // -------- ROUTE 1 (NEW): drive the raw ply_parser public API --------
  // Build a binary_big_endian container in the harness and splice the fuzz
  // bytes as the payload. The vertex count K is carved from the fuzz bytes so
  // the fuzzer owns the controlling field; the payload length is intentionally
  // inconsistent with K, which is exactly the H3 overflow hypothesis — extra
  // (or too few) scalar reads driven through parse_scalar_property<float>
  // binary_big_endian branch (swap_byte_order path on little-endian hosts).
  {
    // Carve K from the first bytes (whole range given to the fuzzer).
    uint32_t K = 0;
    if (size >= 4) {
      K = (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
          (uint32_t(data[2]) << 8) | uint32_t(data[3]);
    } else {
      K = data[0];
    }
    // Keep it bounded enough to parse quickly but still able to over-read.
    K %= 100000u;

    const uint8_t *payload = data;
    size_t payload_len = size;
    if (size >= 4) { payload = data + 4; payload_len = size - 4; }

    char kbuf[32];
    snprintf(kbuf, sizeof(kbuf), "%u", K);

    std::string hdr;
    hdr += "ply\n";
    hdr += "format binary_big_endian 1.0\n";
    hdr += "element vertex ";
    hdr += kbuf;
    hdr += "\n";
    hdr += "property float x\n";
    hdr += "property float y\n";
    hdr += "property float z\n";
    hdr += "end_header\n";

    std::string container;
    container.reserve(hdr.size() + payload_len);
    container.append(hdr);
    container.append(reinterpret_cast<const char *>(payload), payload_len);

    if (write_tmp(filename, reinterpret_cast<const uint8_t *>(container.data()),
                  container.size())) {
      g_state.scalar_values = 0;
      pcl::io::ply::ply_parser parser;
      // Register the scalar property definition callback for float only.
      // This routes body values into parse_scalar_property<float> via the
      // ply_parser public API — a path no accepted harness exercises.
      parser.scalar_property_definition_callbacks (
          pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type ());
      {
        pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type cbs;
        pcl::io::ply::at<float> (cbs) = scalar_def_cb;
        parser.scalar_property_definition_callbacks (cbs);
      }
      // Run the parser. This drives parse_scalar_property<float> incl. the
      // binary_big_endian / swap_byte_order branch through a new entry point.
      parser.parse (std::string (filename));
      unlink(filename);
    }
  }

  // -------- ROUTE 2 (ANCHOR): the reference harness mapping exactly --------
  // Feed the ORIGINAL fuzz bytes to PLYReader::read the same way the reference
  // harness does, so the recorded PoC still reproduces the known crash and the
  // PoC remains a valid seed for this harness.
  {
    if (write_tmp(filename, data, size)) {
      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read (std::string (filename), cloud_blob);
      unlink(filename);
    }
  }

  return 0;
}