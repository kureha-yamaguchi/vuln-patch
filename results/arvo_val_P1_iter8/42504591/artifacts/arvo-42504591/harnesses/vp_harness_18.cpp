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

// A sibling consumer of the ply_parser scalar-property callback mechanism,
// modelled on ply_to_ply_converter::scalar_property_callback: it accepts the
// same stream of scalar values the PLYReader path consumes and writes them
// into a buffer sized from the header-declared element count -- the same
// trusted-count-equals-data assumption that underlies the original crash.
namespace {

struct SiblingConsumer {
  std::vector<unsigned char> buffer_;
  std::size_t element_count_ = 0;
  std::size_t point_step_ = 0;
  std::size_t element_index_ = 0;
  std::size_t offset_before_ = 0;

  // element begin callback: reset per-vertex offset
  void begin_element() {
    offset_before_ = 0;
  }

  // element end callback: advance to next vertex
  void end_element() {
    ++element_index_;
  }

  // Mirror of vertexScalarPropertyCallback: memcpy into a count-sized buffer
  // without reconciling actual scalar count against declared element count.
  template <typename Scalar>
  void scalar_property_callback(Scalar value) {
    if (point_step_ == 0)
      return;
    std::size_t pos = element_index_ * point_step_ + offset_before_;
    if (pos + sizeof(Scalar) <= buffer_.size()) {
      std::memcpy(&buffer_[pos], &value, sizeof(Scalar));
    }
    offset_before_ += sizeof(Scalar);
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor: same bytes-to-file mapping as the reference harness, so the
  //     recorded PoC remains a valid seed. ---
  if (size == 0)
    return 0;

  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply2ply.%d", (int)getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, 1, size, fp);
  fclose(fp);

  // --- Route 1 (NEW): drive the raw ply_parser with our own sibling scalar
  //     property callbacks, modelling the ply_to_ply_converter consumer.
  //     This exercises parse_scalar_property for float/double/int/uint types
  //     through a different consumer than PLYReader. ---
  SiblingConsumer consumer;

  try {
    pcl::io::ply::ply_parser parser;

    // Swallow errors so the parser keeps going on malformed input.
    parser.info_callback(
        [](std::size_t, const std::string &) {});
    parser.warning_callback(
        [](std::size_t, const std::string &) {});
    parser.error_callback(
        [](std::size_t, const std::string &) {});

    // magic / format / comment / obj_info: no-ops.
    parser.magic_callback([]() {});
    parser.format_callback(
        [](pcl::io::ply::format_type, const std::string &) {});
    parser.comment_callback([](const std::string &) {});
    parser.obj_info_callback([](const std::string &) {});

    // Element definition: size the buffer from the header-declared count,
    // exactly as the vulnerable readHeader does, then return begin/end
    // handlers that track the per-element write offset.
    parser.element_definition_callback(
        [&consumer](const std::string & /*name*/, std::size_t count)
            -> std::tuple<std::function<void()>, std::function<void()>> {
          consumer.element_count_ = count;
          consumer.element_index_ = 0;
          consumer.point_step_ = 0; // computed once properties are seen
          return std::make_tuple(
              std::function<void()>([&consumer]() { consumer.begin_element(); }),
              std::function<void()>([&consumer]() { consumer.end_element(); }));
        });

    // Scalar property definition: compute point_step from declared properties,
    // (re)allocate the count-sized buffer, and install the sibling scalar
    // callback for each supported scalar type.
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    pcl::io::ply::ply_parser::at<float>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(float)> {
      consumer.point_step_ += sizeof(float);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](float v) {
        consumer.scalar_property_callback<float>(v);
      };
    };

    pcl::io::ply::ply_parser::at<double>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(double)> {
      consumer.point_step_ += sizeof(double);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](double v) {
        consumer.scalar_property_callback<double>(v);
      };
    };

    pcl::io::ply::ply_parser::at<pcl::io::ply::int32>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(pcl::io::ply::int32)> {
      consumer.point_step_ += sizeof(pcl::io::ply::int32);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](pcl::io::ply::int32 v) {
        consumer.scalar_property_callback<pcl::io::ply::int32>(v);
      };
    };

    pcl::io::ply::ply_parser::at<pcl::io::ply::uint32>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(pcl::io::ply::uint32)> {
      consumer.point_step_ += sizeof(pcl::io::ply::uint32);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](pcl::io::ply::uint32 v) {
        consumer.scalar_property_callback<pcl::io::ply::uint32>(v);
      };
    };

    pcl::io::ply::ply_parser::at<pcl::io::ply::int8>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(pcl::io::ply::int8)> {
      consumer.point_step_ += sizeof(pcl::io::ply::int8);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](pcl::io::ply::int8 v) {
        consumer.scalar_property_callback<pcl::io::ply::int8>(v);
      };
    };

    pcl::io::ply::ply_parser::at<pcl::io::ply::uint8>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(pcl::io::ply::uint8)> {
      consumer.point_step_ += sizeof(pcl::io::ply::uint8);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](pcl::io::ply::uint8 v) {
        consumer.scalar_property_callback<pcl::io::ply::uint8>(v);
      };
    };

    pcl::io::ply::ply_parser::at<pcl::io::ply::int16>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(pcl::io::ply::int16)> {
      consumer.point_step_ += sizeof(pcl::io::ply::int16);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](pcl::io::ply::int16 v) {
        consumer.scalar_property_callback<pcl::io::ply::int16>(v);
      };
    };

    pcl::io::ply::ply_parser::at<pcl::io::ply::uint16>(scalar_cbs) =
        [&consumer](const std::string &, const std::string &)
            -> std::function<void(pcl::io::ply::uint16)> {
      consumer.point_step_ += sizeof(pcl::io::ply::uint16);
      consumer.buffer_.assign(consumer.element_count_ * consumer.point_step_, 0);
      return [&consumer](pcl::io::ply::uint16 v) {
        consumer.scalar_property_callback<pcl::io::ply::uint16>(v);
      };
    };

    parser.scalar_property_definition_callbacks(scalar_cbs);

    parser.parse(std::string(filename));
  } catch (...) {
    // library may throw on malformed input; swallow it.
  }

  // --- Route 2 (ANCHOR): reproduce the original consumer path so the recorded
  //     PoC still reaches the known crash site on the vulnerable build. ---
  try {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(std::string(filename), cloud_blob);
  } catch (...) {
    // swallow
  }

  unlink(filename);
  return 0;
}