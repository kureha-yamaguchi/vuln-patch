#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sstream>
#include <fstream>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW route into the region: it drives the public
// pcl::io::ply::ply_parser directly (a project entry point no accepted
// harness calls), installing our own scalar property definition callbacks.
// This is the same callback mechanism the ply_to_obj_converter (H7) uses to
// consume per-vertex scalar properties. We feed it the same PLY bytes so the
// parser iterates element/property declarations and emits scalar callbacks
// based on the trusted, unvalidated declared vertex count -- exercising the
// root-cause assumption (declared count == number of emitted scalar values)
// at a different call site from the PLYReader path.

namespace {

// Converter-style sink that accumulates scalar values into a buffer sized
// from the DECLARED vertex count, mirroring how a vertex-consuming tool
// (obj converter) would build its output buffer. If the parser emits more
// scalar values than declared * properties, this is the same mismatch the
// root cause describes.
struct VertexSink {
  std::size_t declared_vertices = 0;
  std::size_t properties_per_vertex = 0;
  std::size_t emitted = 0;

  template <typename T>
  void value(T /*v*/) {
    ++emitted;
    // Oracle: the parser must never feed more scalar values than the
    // header's declared vertex count * number of declared properties.
    // Any correct implementation reconciles these; a divergence is the
    // root-cause symptom (buffer sized from declared count, writes beyond).
    const std::size_t declared_total =
        declared_vertices * properties_per_vertex;
    if (properties_per_vertex > 0 && emitted > declared_total) {
      fprintf(stderr,
              "[oracle:ply_scalar_count] parser emitted %zu scalar values but "
              "header declared %zu vertices * %zu properties = %zu\n",
              emitted, declared_vertices, properties_per_vertex,
              declared_total);
      std::abort();
    }
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- Anchor: keep the reference harness's bytes->API mapping ----
  // The reference harness writes (data,size) verbatim to a file and reads it.
  // We do the same for the PLYReader path so the recorded PoC stays valid,
  // but we ALSO drive the new ply_parser route first on the fixed build.

  // 1) NEW ROUTE: feed the same bytes into a raw pcl::io::ply::ply_parser.
  try {
    std::string buf(reinterpret_cast<const char *>(data), size);

    // Write to a temp file because ply_parser::parse takes a filename.
    char pfilename[256];
    sprintf(pfilename, "/tmp/libfuzzer_pp.%d", getpid());
    {
      std::ofstream ofs(pfilename, std::ios::binary);
      if (ofs) {
        ofs.write(buf.data(), static_cast<std::streamsize>(buf.size()));
      }
    }

    pcl::io::ply::ply_parser parser;
    VertexSink sink;

    // Track declared element count / property count from the parser's own
    // element/property definition callbacks so our oracle has ground truth.
    using element_callbacks_type =
        pcl::io::ply::ply_parser::element_definition_callbacks_type;
    using scalar_callbacks_type =
        pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type;

    element_callbacks_type element_cbs;
    scalar_callbacks_type scalar_cbs;

    std::string current_element;

    // element_definition_callback: returns begin/end functions for an element.
    std::get<0>(element_cbs) =
        [&sink, &current_element](const std::string &element_name,
                                  std::size_t count)
        -> std::tuple<std::function<void()>, std::function<void()> > {
      current_element = element_name;
      if (element_name == "vertex") {
        sink.declared_vertices = count;
        sink.properties_per_vertex = 0;
        sink.emitted = 0;
      }
      return std::tuple<std::function<void()>, std::function<void()> >(
          []() {}, []() {});
    };

    // scalar_property_definition_callback for float: counts a property on the
    // current element and returns the per-value callback.
    pcl::io::ply::at<float>(scalar_cbs) =
        [&sink, &current_element](const std::string & /*element_name*/,
                                  const std::string & /*property_name*/)
        -> std::function<void(float)> {
      if (current_element == "vertex")
        ++sink.properties_per_vertex;
      return [&sink](float v) { sink.value<float>(v); };
    };

    // scalar_property_definition_callback for double.
    pcl::io::ply::at<double>(scalar_cbs) =
        [&sink, &current_element](const std::string & /*element_name*/,
                                  const std::string & /*property_name*/)
        -> std::function<void(double)> {
      if (current_element == "vertex")
        ++sink.properties_per_vertex;
      return [&sink](double v) { sink.value<double>(v); };
    };

    // scalar_property_definition_callback for int32.
    pcl::io::ply::at<pcl::io::ply::int32>(scalar_cbs) =
        [&sink, &current_element](const std::string & /*element_name*/,
                                  const std::string & /*property_name*/)
        -> std::function<void(pcl::io::ply::int32)> {
      if (current_element == "vertex")
        ++sink.properties_per_vertex;
      return [&sink](pcl::io::ply::int32 v) {
        sink.value<pcl::io::ply::int32>(v);
      };
    };

    // scalar_property_definition_callback for uint8.
    pcl::io::ply::at<pcl::io::ply::uint8>(scalar_cbs) =
        [&sink, &current_element](const std::string & /*element_name*/,
                                  const std::string & /*property_name*/)
        -> std::function<void(pcl::io::ply::uint8)> {
      if (current_element == "vertex")
        ++sink.properties_per_vertex;
      return [&sink](pcl::io::ply::uint8 v) {
        sink.value<pcl::io::ply::uint8>(v);
      };
    };

    parser.element_definition_callback(element_cbs);
    parser.scalar_property_definition_callbacks(scalar_cbs);

    parser.parse(std::string(pfilename));

    unlink(pfilename);
  } catch (...) {
    // Library may throw on malformed input; mirror project tolerance.
    return 0;
  }

  // 2) ANCHOR: the exact reference-harness path, so the recorded PoC still
  //    reproduces the known PLYReader crash on the vulnerable build.
  try {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
      return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    reader.read(filename, cloud_blob);
    unlink(filename);
  } catch (...) {
    return 0;
  }

  return 0;
}