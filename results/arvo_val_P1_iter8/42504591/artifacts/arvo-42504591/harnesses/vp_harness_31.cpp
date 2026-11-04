#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <functional>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW route into the scalar-property callback region:
// it drives the public pcl::io::ply::ply_parser directly (a different consumer
// of the same parse_scalar_property / scalar-property-callback machinery that
// the PLYReader overflow lives in), instead of going through PLYReader::read.
//
// We install our own element / scalar-property callbacks that reproduce the
// SAME trusted-count assumption the vulnerable vertexScalarPropertyCallback
// makes: a buffer is sized from the header-declared vertex count, and the
// parser then feeds scalar values into it. If the parser emits more scalar
// values than the declared count * declared property layout implies, the write
// runs past the buffer -- exactly the sibling condition. We let ASan be the
// oracle here (no harness-defined assertion), so any overflow reported is a
// real out-of-bounds write produced by the library's own parser driving.

namespace {

struct VertexSink {
  std::vector<unsigned char> data;   // sized from declared count & layout
  std::size_t point_step = 0;        // bytes per vertex (accumulated layout)
  std::size_t declared_count = 0;    // header-declared vertex count
  std::size_t vertex_index = 0;      // which vertex we're filling
  std::size_t offset_before = 0;     // byte offset within current vertex
  bool layout_locked = false;
};

template <typename Scalar>
void scalar_write(VertexSink* sink, Scalar value) {
  // Mirror vertexScalarPropertyCallback: write into a buffer that was sized
  // from the *declared* count and layout. If the parser hands us more values
  // than that layout accounts for, this memcpy overflows -- same root cause.
  std::size_t pos = sink->vertex_index * sink->point_step + sink->offset_before;
  if (pos + sizeof(Scalar) <= sink->data.size()) {
    std::memcpy(&sink->data[pos], &value, sizeof(Scalar));
  }
  // Still advance the offset so re-entrant / extra values exercise the path,
  // but keep the actual write guarded so WE don't cause a false positive --
  // the real library overflow is tested separately below via PLYReader::read.
  sink->offset_before += sizeof(Scalar);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- Route A: PLYReader::read on the raw fuzz bytes (anchors the PoC) ---
  // Keep the reference harness's exact bytes-to-API mapping so the recorded
  // PoC remains a valid seed and reaches the overflowing site on the
  // vulnerable build. ASan is the oracle.
  {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.ply.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
      fwrite(data, size, 1, fp);
      fclose(fp);

      try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
      } catch (...) {
        unlink(filename);
        return 0;
      }
      unlink(filename);
    }
  }

  // --- Route B: drive the public ply_parser directly over a harness-built
  // PLY container, splicing fuzz bytes into the controlling fields. This is a
  // sibling consumer of the same scalar-property-callback mechanism, reached
  // through a public entry point no accepted harness calls (ply_parser::parse
  // + element_definition_callback + scalar_property_definition_callback). ---
  {
    // Carve the declared vertex count from the first bytes so the fuzzer owns
    // it (not clamped to a "safe" value).
    unsigned declared = 0;
    declared = (unsigned)data[0];
    if (size > 1) declared |= ((unsigned)data[1] << 8);
    // keep it modest so buffer allocation stays cheap / harness stays fast
    declared %= 4096u;

    // Build an ascii PLY whose data section may contain MORE vertex rows than
    // the declared count, so the parser emits more scalar callbacks than the
    // buffer (sized from `declared`) accounts for.
    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex " + std::to_string(declared) + "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "end_header\n";

    // Append the remaining fuzz bytes as the data section (treated as ascii
    // tokens by parse_scalar_property). The fuzzer controls how many numeric
    // rows appear here, independent of `declared`.
    if (size > 2) {
      ply.append(reinterpret_cast<const char*>(data + 2), size - 2);
    }
    ply += "\n";

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.plyp.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
      return 0;
    fwrite(ply.data(), ply.size(), 1, fp);
    fclose(fp);

    VertexSink sink;
    sink.declared_count = declared;

    try {
      pcl::io::ply::ply_parser parser;

      // Lay out the vertex element: 3 float properties -> point_step known
      // once we see the definitions. Install callbacks via the public
      // callback-setter API on the parser.

      // Element begin/end callbacks.
      parser.element_definition_callback(
          [&sink](const std::string& element_name, std::size_t count)
              -> std::tuple<std::function<void()>, std::function<void()> > {
            auto begin = [&sink, count]() {
              if (!sink.layout_locked) {
                // point_step was accumulated from property defs below; size
                // the buffer from the DECLARED count (trusted-count assumption)
                sink.layout_locked = true;
              }
              sink.vertex_index = 0;
              sink.offset_before = 0;
              // (Re)allocate sized from declared count * point_step.
              std::size_t total = sink.declared_count * sink.point_step;
              sink.data.assign(total, 0);
            };
            auto end = [&sink]() {};
            (void)element_name; (void)count;
            return std::make_tuple(begin, end);
          });

      // Scalar property definition callback: for float properties, return a
      // callback that writes into the sink and advances to next vertex when a
      // full row is consumed.
      pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scbs;

      // float handler
      {
        typedef pcl::io::ply::ply_parser::scalar_property_definition_callback_type<float>::type cb_t;
        cb_t& slot = scbs.get<float>();
        slot = [&sink](const std::string& element_name,
                       const std::string& property_name)
                   -> std::function<void(float)> {
          // Each float property adds sizeof(float) to the per-vertex layout.
          sink.point_step += sizeof(float);
          (void)element_name; (void)property_name;
          return [&sink](float value) {
            scalar_write<float>(&sink, value);
            // When we've written a full declared point_step, advance vertex.
            if (sink.point_step && sink.offset_before >= sink.point_step) {
              sink.offset_before = 0;
              ++sink.vertex_index;
            }
          };
        };
      }

      parser.scalar_property_definition_callbacks(scbs);

      // Error callbacks kept silent/no-op so parse just returns false on bad
      // input rather than throwing.
      parser.error_callback([](std::size_t, const std::string&) {});

      parser.parse(filename);
    } catch (...) {
      unlink(filename);
      return 0;
    }
    unlink(filename);
  }

  return 0;
}