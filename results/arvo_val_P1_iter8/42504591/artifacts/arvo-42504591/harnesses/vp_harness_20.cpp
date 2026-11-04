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

// H6: drive the same ply_parser scalar-property callback mechanism that
// ply_to_ply_converter::scalar_property_callback consumes. We install our own
// scalar property callbacks (a sibling consumer of the parser) and let the
// parser feed values. The root cause: a consumer trusts the header-declared
// element count to size its buffer, then writes one slot per emitted scalar
// value with no bound check -- so when the data section emits MORE scalar
// values than declared, the write runs past the buffer.
//
// We reproduce that *consumer* pattern here faithfully but SAFELY: the buffer
// is sized from the declared count (capped so the harness itself never OOMs),
// and we ALSO maintain an independent, correctly-tracked expectation. If the
// parser emits more values than the declared count permits, that is the bug
// class -- we report it via an oracle rather than letting the harness itself
// scribble out of bounds.

namespace {

struct MockConsumer {
  // Mirrors ply_to_ply_converter's trust of the declared vertex count.
  std::size_t declared_count_ = 0;   // from 'element vertex N'
  std::size_t point_floats_   = 0;   // number of scalar props per element
  std::size_t props_seen_this_point_ = 0;
  std::size_t points_filled_  = 0;   // how many full points we have written
  std::vector<float> buffer_;        // sized from declared count (capped)
  std::size_t buffer_slots_ = 0;     // capacity in float slots
  bool overflow_detected_ = false;

  void begin_element(std::size_t count, std::size_t props) {
    // Cap the allocation so the harness itself cannot OOM on a huge declared
    // count -- the bug is about writing past the buffer, not about allocating.
    const std::size_t kCapSlots = 1u << 20; // 1M floats = 4MB max
    declared_count_ = count;
    point_floats_   = props;
    props_seen_this_point_ = 0;
    points_filled_  = 0;

    std::size_t want = 0;
    if (props != 0 && count != 0) {
      // overflow-safe multiply with cap
      if (count > kCapSlots / props) want = kCapSlots;
      else want = count * props;
    }
    if (want > kCapSlots) want = kCapSlots;
    buffer_.assign(want, 0.0f);
    buffer_slots_ = want;
  }

  // Called per scalar value, exactly as the converter's scalar callback is.
  void scalar(float value) {
    if (point_floats_ == 0) return;

    // Compute the slot index the trusting consumer would use.
    std::size_t idx = points_filled_ * point_floats_ + props_seen_this_point_;

    // ORACLE: a correct consumer must never be asked to store more scalar
    // values than its declared layout provides room for. If the parser emits
    // an index beyond what the declared element count sized, that is the
    // declared-count-vs-emitted-values divergence at the heart of the crash.
    if (idx >= buffer_slots_) {
      if (!overflow_detected_) {
        overflow_detected_ = true;
        fprintf(stderr,
                "[oracle:h6-count-mismatch] scalar value #%zu exceeds buffer "
                "sized for declared count %zu (props/pt=%zu, slots=%zu)\n",
                idx, declared_count_, point_floats_, buffer_slots_);
        std::abort();
      }
      return; // never actually write out of bounds
    }

    buffer_[idx] = value; // safe write, index checked above

    if (++props_seen_this_point_ >= point_floats_) {
      props_seen_this_point_ = 0;
      ++points_filled_;
    }
  }
};

bool g_initialized = false;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  // Write the fuzz bytes verbatim to a temp file (same bytes-to-API mapping as
  // the reference harness: no re-encoding, no length prefix). The recorded PoC
  // is a valid seed because it is passed through unchanged.
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply2ply.%d", (int)getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp) return 0;
  if (fwrite(data, 1, size, fp) != size) { fclose(fp); unlink(filename); return 0; }
  fclose(fp);

  std::string fname(filename);

  try {
    pcl::io::ply::ply_parser parser;

    MockConsumer consumer;

    // Benign diagnostic callbacks (keep parser quiet, exercise its surface).
    parser.info_callback(
        [](std::size_t, const std::string&) {});
    parser.warning_callback(
        [](std::size_t, const std::string&) {});
    parser.error_callback(
        [](std::size_t, const std::string&) {});

    // Track current element's declared count across property definitions.
    struct ElemState {
      std::size_t count = 0;
      std::size_t props = 0;
      std::string name;
    } elem;

    // element_definition_callback: capture declared count (the trusted field).
    parser.element_definition_callback(
        [&consumer, &elem](const std::string& element_name,
                           std::size_t count)
        -> std::tuple<std::function<void()>, std::function<void()>> {
          elem.name  = element_name;
          elem.count = count;
          elem.props = 0;
          auto begin = [&consumer, &elem]() {
            consumer.begin_element(elem.count, elem.props);
          };
          auto end = []() {};
          return std::tuple<std::function<void()>, std::function<void()>>(
              begin, end);
        });

    // scalar_property_definition_callbacks: install a scalar callback for each
    // concrete scalar type. Each counts toward props-per-point and routes the
    // emitted value into the trusting consumer (the sibling of
    // ply_to_ply_converter::scalar_property_callback).
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    auto make_float_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(float)> {
      ++elem.props;
      return [&consumer](float v) { consumer.scalar(v); };
    };
    auto make_double_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(double)> {
      ++elem.props;
      return [&consumer](double v) { consumer.scalar(static_cast<float>(v)); };
    };
    auto make_i8_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::int8)> {
      ++elem.props;
      return [&consumer](pcl::io::ply::int8 v) {
        consumer.scalar(static_cast<float>(v));
      };
    };
    auto make_u8_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::uint8)> {
      ++elem.props;
      return [&consumer](pcl::io::ply::uint8 v) {
        consumer.scalar(static_cast<float>(v));
      };
    };
    auto make_i16_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::int16)> {
      ++elem.props;
      return [&consumer](pcl::io::ply::int16 v) {
        consumer.scalar(static_cast<float>(v));
      };
    };
    auto make_u16_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::uint16)> {
      ++elem.props;
      return [&consumer](pcl::io::ply::uint16 v) {
        consumer.scalar(static_cast<float>(v));
      };
    };
    auto make_i32_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::int32)> {
      ++elem.props;
      return [&consumer](pcl::io::ply::int32 v) {
        consumer.scalar(static_cast<float>(v));
      };
    };
    auto make_u32_cb =
        [&consumer, &elem](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::uint32)> {
      ++elem.props;
      return [&consumer](pcl::io::ply::uint32 v) {
        consumer.scalar(static_cast<float>(v));
      };
    };

    // The scalar_property_definition_callbacks_type is a boost::mpl-indexed
    // tuple; the correct accessor is the member template
    // ply_parser::at<T>(callbacks). Assign one factory per scalar type.
    pcl::io::ply::ply_parser::at<pcl::io::ply::float32>(scalar_cbs)  = make_float_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::float64>(scalar_cbs)  = make_double_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::int8>(scalar_cbs)     = make_i8_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::uint8>(scalar_cbs)    = make_u8_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::int16>(scalar_cbs)    = make_i16_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::uint16>(scalar_cbs)   = make_u16_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::int32>(scalar_cbs)    = make_i32_cb;
    pcl::io::ply::ply_parser::at<pcl::io::ply::uint32>(scalar_cbs)   = make_u32_cb;

    parser.scalar_property_definition_callbacks(scalar_cbs);

    // Drive the same parser the converters drive. This handles ascii AND
    // binary_little_endian / binary_big_endian formats from the header, and
    // dispatches to parse_scalar_property<T> for every declared property --
    // exactly the mechanism behind the crash.
    parser.parse(fname);

    (void)g_initialized;
  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}