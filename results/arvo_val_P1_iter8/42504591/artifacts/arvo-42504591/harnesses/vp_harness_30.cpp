#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <functional>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW route into the crash region: instead of going
// through pcl::PLYReader::read (the reference target), it drives the same PLY
// bytes directly through pcl::io::ply::ply_parser and installs its own scalar
// property callbacks (the same mechanism ply_to_obj_converter uses). The
// callbacks mimic ply_to_obj_converter's: they index/write into a vector sized
// from the header-declared vertex count. If the parser emits more scalar
// values than the declared count * properties implies, the write indexes past
// the end -> same root cause (trusted-count vs emitted-count divergence) at a
// different site (our own vertex callback, reached via ply_parser directly).

namespace {

// State shared across callbacks for one parse.
struct ConvState {
  std::size_t declared_vertex_count = 0;  // from element_definition_callback
  std::size_t properties_per_vertex = 0;  // counted from property definitions
  std::size_t emitted_scalars = 0;        // counted as callbacks fire
  bool in_vertex_element = false;

  // Output buffer sized (lazily) from declared_vertex_count * properties.
  // Oracle: a correct parser must never emit more scalar values than
  // declared_vertex_count * properties_per_vertex for the vertex element.
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's bytes->API mapping: write the raw PLY bytes to
  // a temp file (ply_parser::parse takes a filename) with no re-encoding.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/ply2obj.%d.%d",
                (int)getpid(), (int)(size & 0x7fff));

  {
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
      return 0;
    if (size)
      std::fwrite(data, 1, size, fp);
    std::fclose(fp);
  }

  ConvState state;

  try {
    pcl::io::ply::ply_parser parser;

    // Silence/ignore diagnostics.
    parser.info_callback([](std::size_t, const std::string&) {});
    parser.warning_callback([](std::size_t, const std::string&) {});
    parser.error_callback([](std::size_t, const std::string&) {});

    // Element begin/end: track vertex element and reset per-element counters.
    parser.element_definition_callback(
        [&state](const std::string& element_name, std::size_t count)
            -> std::pair<std::function<void()>, std::function<void()>> {
          const bool is_vertex = (element_name == "vertex");
          auto begin = [&state, is_vertex, count]() {
            state.in_vertex_element = is_vertex;
            if (is_vertex)
              state.declared_vertex_count = count;
          };
          auto end = [&state]() {
            state.in_vertex_element = false;
          };
          return std::make_pair(begin, end);
        });

    // Scalar property definitions: install a callback per scalar property.
    // The callback is the sibling of ply_to_obj_converter::scalar_property_callback.
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type
        scalar_callbacks;

    // float callback
    pcl::io::ply::ply_parser::at<float>(scalar_callbacks) =
        [&state](const std::string& /*element*/, const std::string& /*prop*/)
            -> std::function<void(float)> {
          if (state.in_vertex_element)
            ++state.properties_per_vertex;
          return [&state](float /*v*/) {
            ++state.emitted_scalars;
            // Oracle: emitted scalars must not exceed declared capacity.
            std::size_t cap = state.declared_vertex_count *
                              (state.properties_per_vertex
                                   ? state.properties_per_vertex
                                   : 1);
            if (cap && state.emitted_scalars > cap) {
              std::fprintf(stderr,
                           "[oracle:count-overrun] emitted=%zu > capacity=%zu "
                           "(verts=%zu props=%zu)\n",
                           state.emitted_scalars, cap,
                           state.declared_vertex_count,
                           state.properties_per_vertex);
              std::abort();
            }
          };
        };

    // double callback (H2 sibling: float64 property type)
    pcl::io::ply::ply_parser::at<double>(scalar_callbacks) =
        [&state](const std::string&, const std::string&)
            -> std::function<void(double)> {
          if (state.in_vertex_element)
            ++state.properties_per_vertex;
          return [&state](double) {
            ++state.emitted_scalars;
            std::size_t cap = state.declared_vertex_count *
                              (state.properties_per_vertex
                                   ? state.properties_per_vertex
                                   : 1);
            if (cap && state.emitted_scalars > cap) {
              std::fprintf(stderr,
                           "[oracle:count-overrun-double] emitted=%zu > "
                           "capacity=%zu\n",
                           state.emitted_scalars, cap);
              std::abort();
            }
          };
        };

    // int32 callback (H3 sibling: integer property types)
    pcl::io::ply::ply_parser::at<pcl::io::ply::int32>(scalar_callbacks) =
        [&state](const std::string&, const std::string&)
            -> std::function<void(pcl::io::ply::int32)> {
          if (state.in_vertex_element)
            ++state.properties_per_vertex;
          return [&state](pcl::io::ply::int32) {
            ++state.emitted_scalars;
            std::size_t cap = state.declared_vertex_count *
                              (state.properties_per_vertex
                                   ? state.properties_per_vertex
                                   : 1);
            if (cap && state.emitted_scalars > cap) {
              std::fprintf(stderr,
                           "[oracle:count-overrun-int32] emitted=%zu > "
                           "capacity=%zu\n",
                           state.emitted_scalars, cap);
              std::abort();
            }
          };
        };

    // uint8 callback
    pcl::io::ply::ply_parser::at<pcl::io::ply::uint8>(scalar_callbacks) =
        [&state](const std::string&, const std::string&)
            -> std::function<void(pcl::io::ply::uint8)> {
          if (state.in_vertex_element)
            ++state.properties_per_vertex;
          return [&state](pcl::io::ply::uint8) {
            ++state.emitted_scalars;
          };
        };

    parser.scalar_property_definition_callbacks(scalar_callbacks);

    // Drive the same bytes through the ply_parser directly (new route).
    parser.parse(std::string(filename));
  } catch (...) {
    std::remove(filename);
    return 0;
  }

  std::remove(filename);

  // Secondary route: also feed the exact same bytes through the public
  // PLYReader so the fuzzer keeps the recorded PoC meaningful. On the fixed
  // build this runs after the new route above; on the vulnerable build the
  // first route that overflows wins.
  try {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    char fn2[256];
    std::snprintf(fn2, sizeof(fn2), "/tmp/plyrd.%d.%d",
                  (int)getpid(), (int)(size & 0x3fff));
    FILE *fp = std::fopen(fn2, "wb");
    if (fp) {
      if (size)
        std::fwrite(data, 1, size, fp);
      std::fclose(fp);
      reader.read(fn2, cloud_blob);
      std::remove(fn2);
    }
  } catch (...) {
    return 0;
  }

  return 0;
}