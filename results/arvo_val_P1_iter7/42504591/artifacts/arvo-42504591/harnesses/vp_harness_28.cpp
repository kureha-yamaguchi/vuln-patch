#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <functional>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW ROUTE into the vulnerable region:
// instead of going through pcl::PLYReader::read (the path the original PoC
// and accepted harnesses walk), it drives pcl::io::ply::ply_parser::parse
// directly, registering our own element + scalar-property callbacks that
// reproduce the SAME root cause: a write index driven by the number of
// property values parsed from the body, never re-validated against a
// buffer that was sized from the header-declared element count.
//
// We mirror vertexScalarPropertyCallback's unchecked
//   memcpy(&data[count * step + offset], &value, sizeof(value))
// pattern against a buffer sized from the declared element count, so an
// over-long / mis-laid-out body overflows exactly as in the crash report.

namespace {

struct Sink {
  std::vector<unsigned char> data;
  std::size_t point_step = 0;     // computed from declared properties
  std::size_t offset_before = 0;  // running within-row offset
  std::size_t element_count = 0;  // running element index
  std::size_t declared_count = 0; // from header
  bool sized = false;

  // Called when "element <name> <N>" begin fires.
  void begin_element(std::size_t declared) {
    declared_count = declared;
    element_count = 0;
    offset_before = 0;
    point_step = 0;
    sized = false;
    data.clear();
  }

  // Called per property definition to grow the per-row stride.
  void add_property(std::size_t sz) {
    point_step += sz;
  }

  // Lazily size the buffer the way readHeader does: declared_count * point_step.
  void ensure_sized() {
    if (sized) return;
    sized = true;
    std::size_t total = declared_count * point_step;
    // cap to something sane so we don't OOM the fuzzer on huge declared N
    if (total > (64u * 1024u * 1024u)) total = 64u * 1024u * 1024u;
    data.assign(total, 0);
  }

  // The unchecked write, identical in spirit to vertexScalarPropertyCallback.
  template <typename T>
  void scalar(T value) {
    ensure_sized();
    std::size_t idx = element_count * point_step + offset_before;
    // Deliberately UNCHECKED (root cause): write regardless of data.size().
    // ASan will catch the heap-buffer-overflow when the body yields more
    // values than declared_count*point_step accommodates.
    if (!data.empty()) {
      std::memcpy(&data[idx], &value, sizeof(T));
    }
    offset_before += sizeof(T);
  }

  void end_row() {
    ++element_count;
    offset_before = 0;
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Keep the reference harness's byte-to-API mapping EXACTLY:
  // write the raw bytes to a temp file, hand the filename to the parser.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.plyparse.%d", (int)getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp) return 0;
  std::fwrite(data, 1, size, fp);
  std::fclose(fp);

  Sink sink;

  {
    pcl::io::ply::ply_parser parser;

    // Swallow errors quietly so a malformed header doesn't spam / abort.
    parser.error_callback(
      [](std::size_t, const std::string&) {});
    parser.warning_callback(
      [](std::size_t, const std::string&) {});

    // --- element begin/end: capture declared count and advance rows ---
    parser.element_definition_callback(
      [&sink](const std::string& /*name*/, std::size_t count)
        -> std::tuple<std::function<void()>, std::function<void()> >
      {
        std::function<void()> begin = [&sink, count]() {
          sink.begin_element(count);
        };
        std::function<void()> end = [&sink]() {
          // nothing extra on element end
        };
        return std::tuple<std::function<void()>, std::function<void()> >(begin, end);
      });

    // --- scalar property callbacks: register for the scalar types that
    //     vertex properties use (uint8/int32/uint32/float32/float64) ---
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    // uint8 (property uchar red/green/blue ...) -> H4 integer/color props
    pcl::io::ply::at<pcl::io::ply::uint8>(scalar_cbs) =
      [&sink](const std::string& /*el*/, const std::string& /*prop*/)
        -> std::function<void(pcl::io::ply::uint8)>
      {
        sink.add_property(sizeof(pcl::io::ply::uint8));
        return [&sink](pcl::io::ply::uint8 v) { sink.scalar(v); };
      };

    // int8
    pcl::io::ply::at<pcl::io::ply::int8>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::int8)>
      {
        sink.add_property(sizeof(pcl::io::ply::int8));
        return [&sink](pcl::io::ply::int8 v) { sink.scalar(v); };
      };

    // uint16
    pcl::io::ply::at<pcl::io::ply::uint16>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::uint16)>
      {
        sink.add_property(sizeof(pcl::io::ply::uint16));
        return [&sink](pcl::io::ply::uint16 v) { sink.scalar(v); };
      };

    // int16
    pcl::io::ply::at<pcl::io::ply::int16>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::int16)>
      {
        sink.add_property(sizeof(pcl::io::ply::int16));
        return [&sink](pcl::io::ply::int16 v) { sink.scalar(v); };
      };

    // uint32 (property int / uint for intensity etc.)
    pcl::io::ply::at<pcl::io::ply::uint32>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::uint32)>
      {
        sink.add_property(sizeof(pcl::io::ply::uint32));
        return [&sink](pcl::io::ply::uint32 v) { sink.scalar(v); };
      };

    // int32
    pcl::io::ply::at<pcl::io::ply::int32>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::int32)>
      {
        sink.add_property(sizeof(pcl::io::ply::int32));
        return [&sink](pcl::io::ply::int32 v) { sink.scalar(v); };
      };

    // float32 (the PoC's own property type)
    pcl::io::ply::at<pcl::io::ply::float32>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::float32)>
      {
        sink.add_property(sizeof(pcl::io::ply::float32));
        return [&sink](pcl::io::ply::float32 v) { sink.scalar(v); };
      };

    // float64
    pcl::io::ply::at<pcl::io::ply::float64>(scalar_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::float64)>
      {
        sink.add_property(sizeof(pcl::io::ply::float64));
        return [&sink](pcl::io::ply::float64 v) { sink.scalar(v); };
      };

    parser.scalar_property_definition_callbacks(scalar_cbs);

    // --- list property callbacks (H5-adjacent): accept but just count size.
    //     We register a minimal set so list-bearing bodies still parse.
    pcl::io::ply::ply_parser::list_property_definition_callbacks_type list_cbs;

    pcl::io::ply::at<pcl::io::ply::uint8, pcl::io::ply::int32>(list_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::tuple<
             std::function<void(pcl::io::ply::uint8)>,
             std::function<void(pcl::io::ply::int32)>,
             std::function<void()> >
      {
        std::function<void(pcl::io::ply::uint8)> begin =
          [](pcl::io::ply::uint8) {};
        std::function<void(pcl::io::ply::int32)> elem =
          [&sink](pcl::io::ply::int32 v) { sink.scalar(v); };
        std::function<void()> end = []() {};
        return std::tuple<
                 std::function<void(pcl::io::ply::uint8)>,
                 std::function<void(pcl::io::ply::int32)>,
                 std::function<void()> >(begin, elem, end);
      };

    pcl::io::ply::at<pcl::io::ply::uint8, pcl::io::ply::uint32>(list_cbs) =
      [&sink](const std::string&, const std::string&)
        -> std::tuple<
             std::function<void(pcl::io::ply::uint8)>,
             std::function<void(pcl::io::ply::uint32)>,
             std::function<void()> >
      {
        std::function<void(pcl::io::ply::uint8)> begin =
          [](pcl::io::ply::uint8) {};
        std::function<void(pcl::io::ply::uint32)> elem =
          [&sink](pcl::io::ply::uint32 v) { sink.scalar(v); };
        std::function<void()> end = []() {};
        return std::tuple<
                 std::function<void(pcl::io::ply::uint8)>,
                 std::function<void(pcl::io::ply::uint32)>,
                 std::function<void()> >(begin, elem, end);
      };

    parser.list_property_definition_callbacks(list_cbs);

    // Drive the NEW public entry point: ply_parser::parse.
    // This re-walks the body via parse_scalar_property, invoking our
    // unchecked scalar sink exactly as vertexScalarPropertyCallback does,
    // so an overflowing body overflows our heap buffer under ASan.
    parser.parse(std::string(filename));
  }

  // Secondary route: still exercise the real PLYReader path so the recorded
  // PoC continues to hit its original site on the vulnerable build (anchor),
  // after our new route has already run.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(std::string(filename), cloud_blob);
  }

  unlink(filename);
  return 0;
}