#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW ROUTE into the overflow region: it drives the
// shared pcl::io::ply::ply_parser machinery directly (the same machinery the
// ply2obj tool consumes) instead of going through PLYReader::read.  It
// replicates the obj-converter's style of consumer: it installs element and
// scalar/list property callbacks that accumulate per-vertex values into a
// buffer sized from the DECLARED vertex count, then checks whether the number
// of scalar values the parser actually emits exceeds what the declared count
// and property layout promised.  That divergence is the root cause of the
// heap-buffer-overflow in vertexScalarPropertyCallback.

namespace {

struct ObjSink {
  // Declared counts (from element_definition_callback)
  std::size_t declared_vertices = 0;
  // Number of scalar property values emitted for the current element
  std::size_t scalar_values_emitted = 0;
  // Number of vertex instances actually begun
  std::size_t vertex_instances = 0;
  // Number of scalar properties declared for the vertex element
  std::size_t declared_scalar_props = 0;
  bool in_vertex_element = false;
  // The buffer the "obj converter" would fill, sized from declared counts.
  std::vector<float> buffer;
  std::size_t write_index = 0;

  void sizeBuffer() {
    // One slot per declared vertex per declared scalar property, like the
    // consumer that trusts the header.
    std::size_t n = declared_vertices * (declared_scalar_props ? declared_scalar_props : 1);
    // Cap the allocation so we do not OOM on absurd declared counts; the
    // oracle below still detects the write-count divergence.
    if (n > (1u << 22)) n = (1u << 22);
    buffer.assign(n, 0.0f);
    write_index = 0;
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ANCHOR: the PoC is a PLY file.  The reference harness wrote (data,size)
  // verbatim to a file and let the reader parse it.  We keep that exact
  // bytes->file mapping so the recorded PoC is a valid seed, but we route the
  // bytes through ply_parser directly (a different public entry point).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_obj.%d", getpid());
  {
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
      return 0;
    std::fwrite(data, 1, size, fp);
    std::fclose(fp);
  }

  ObjSink sink;

  try {
    pcl::io::ply::ply_parser parser;

    using pcl::io::ply::ply_parser;

    // Element begin / end: mirror what a consumer does to set up per-element
    // output buffers from the declared count.
    ply_parser::element_definition_callback_type element_cb =
        [&sink](const std::string &element_name, std::size_t count)
        -> std::tuple<ply_parser::begin_element_callback_type,
                      ply_parser::end_element_callback_type> {
          bool is_vertex = (element_name == "vertex");
          if (is_vertex) {
            sink.declared_vertices = count;
            sink.declared_scalar_props = 0; // counted as scalar props arrive
          }
          auto begin = [&sink, is_vertex]() {
            if (is_vertex) {
              sink.in_vertex_element = true;
              sink.vertex_instances = 0;
              sink.scalar_values_emitted = 0;
              // Size the buffer once we know declared scalar prop count; but
              // scalar props are declared via scalar_property_definition
              // which fires before begin_element.  So size here.
              sink.sizeBuffer();
            }
          };
          auto end = [&sink, is_vertex]() {
            if (is_vertex)
              sink.in_vertex_element = false;
          };
          return std::make_tuple(
              ply_parser::begin_element_callback_type(begin),
              ply_parser::end_element_callback_type(end));
        };
    parser.element_definition_callback(element_cb);

    // Scalar property definition: install a scalar float callback that writes
    // into the declared-count-sized buffer, exactly the trusted-count
    // assumption that overflows.  This is the obj-converter-style sibling
    // consumer of the same mechanism.
    ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    pcl::io::ply::at<float>(scalar_cbs) =
        [&sink](const std::string &element_name, const std::string &)
        -> std::function<void(float)> {
          bool is_vertex = (element_name == "vertex");
          if (is_vertex)
            sink.declared_scalar_props++;
          return [&sink, is_vertex](float value) {
            if (is_vertex) {
              sink.scalar_values_emitted++;
              // ORACLE: a correct consumer never writes past the buffer it
              // sized from the declared vertex count and property layout.
              if (sink.write_index >= sink.buffer.size()) {
                std::fprintf(stderr,
                             "[oracle:obj-scalar-overflow] scalar value #%zu "
                             "exceeds declared capacity %zu "
                             "(declared_vertices=%zu declared_props=%zu)\n",
                             sink.write_index + 1, sink.buffer.size(),
                             sink.declared_vertices, sink.declared_scalar_props);
                std::abort();
              }
              sink.buffer[sink.write_index++] = value;
              (void)value;
            }
          };
        };

    // Also wire double so float64 properties reach the sibling path.
    pcl::io::ply::at<double>(scalar_cbs) =
        [&sink](const std::string &element_name, const std::string &)
        -> std::function<void(double)> {
          bool is_vertex = (element_name == "vertex");
          if (is_vertex)
            sink.declared_scalar_props++;
          return [&sink, is_vertex](double value) {
            if (is_vertex) {
              if (sink.write_index >= sink.buffer.size()) {
                std::fprintf(stderr,
                             "[oracle:obj-scalar-overflow] double value #%zu "
                             "exceeds declared capacity %zu\n",
                             sink.write_index + 1, sink.buffer.size());
                std::abort();
              }
              sink.buffer[sink.write_index++] = static_cast<float>(value);
            }
          };
        };

    parser.scalar_property_definition_callbacks(scalar_cbs);

    // Error/warning sinks so parse errors don't spew but also don't abort.
    parser.error_callback(
        [](std::size_t, const std::string &) {});
    parser.warning_callback(
        [](std::size_t, const std::string &) {});
    parser.info_callback(
        [](std::size_t, const std::string &) {});

    // Drive the same bytes through the lower-level public parser entry point —
    // a route no accepted harness exercises.
    parser.parse(std::string(filename));

  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}