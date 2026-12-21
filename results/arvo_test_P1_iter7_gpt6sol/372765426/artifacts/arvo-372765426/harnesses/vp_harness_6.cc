#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/SevenZip/Archive.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <vector>

namespace {

struct CRC32Table {
  uint32_t values[256];

  CRC32Table() {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (unsigned bit = 0; bit < 8; ++bit)
        c = (c >> 1) ^ ((c & 1) ? 0xEDB88320u : 0u);
      values[i] = c;
    }
  }
};

uint32_t crc32(const std::vector<uint8_t>& bytes) {
  static const CRC32Table table;
  uint32_t c = 0xFFFFFFFFu;
  for (uint8_t byte : bytes)
    c = table.values[(c ^ byte) & 0xFFu] ^ (c >> 8);
  return ~c;
}

void put32(std::vector<uint8_t>& out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

void put64(std::vector<uint8_t>& out, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i)
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

// The fuzz-controlled property below is at most 513 bytes.
void put7zSize(std::vector<uint8_t>& out, unsigned value) {
  if (value < 0x80) {
    out.push_back(static_cast<uint8_t>(value));
  } else {
    out.push_back(static_cast<uint8_t>(0x80u | (value >> 8)));
    out.push_back(static_cast<uint8_t>(value));
  }
}

std::vector<uint8_t> makeArchive(const uint8_t* data, size_t size) {
  const uint8_t mode = size > 0 ? data[0] : 1;
  const uint8_t metadata = size > 1 ? data[1] : 0;
  const unsigned nameUnits = size > 2 ? data[2] : 0;

  std::vector<uint8_t> header;
  header.push_back(0x01); // Header
  header.push_back(0x05); // FilesInfo
  header.push_back(0x01); // One file
  header.push_back(0x0E); // EmptyStream
  header.push_back(0x01); // Bitmap size
  header.push_back(0x80); // The file has no data stream

  if (metadata & 1) {
    header.push_back(0x0F); // EmptyFile, rather than directory
    header.push_back(0x01);
    header.push_back(0x80);
  }

  if (metadata & 2) {
    header.push_back(0x15); // WinAttributes
    header.push_back(0x06);
    header.push_back(0x01); // Attribute defined for every file
    header.push_back(0x00); // Attributes stored inline
    for (unsigned i = 0; i < 4; ++i)
      header.push_back(size > 3 + i ? data[3 + i] : 0);
  }

  // In particular, an absent Name property tests the SDK-reported
  // zero-length name. Other modes supply fuzz-controlled UTF-16 content or
  // a Name property without its terminator.
  if (!(mode & 1)) {
    const bool terminate = !(mode & 4);
    header.push_back(0x11); // Name
    put7zSize(header, 1 + 2 * nameUnits + (terminate ? 2 : 0));
    header.push_back(0x00); // Names stored inline

    for (unsigned i = 0; i < 2 * nameUnits; ++i) {
      const size_t payloadSize = size > 3 ? size - 3 : 0;
      header.push_back(payloadSize ? data[3 + (i % payloadSize)] : 0);
    }
    if (terminate) {
      header.push_back(0);
      header.push_back(0);
    }
  }

  header.push_back(0x00); // End FilesInfo
  header.push_back(0x00); // End Header

  std::vector<uint8_t> start;
  put64(start, 0); // Next header immediately follows the start header
  put64(start, header.size());
  put32(start, crc32(header));

  std::vector<uint8_t> archive = {
      0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, // 7z signature
      0x00, 0x04                         // Version
  };
  put32(archive, crc32(start));
  archive.insert(archive.end(), start.begin(), start.end());
  archive.insert(archive.end(), header.begin(), header.end());
  return archive;
}

template <class F>
void catchExceptions(const F& func) {
  try {
    func();
  } catch (const std::exception&) {
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Exercise archive entry loading before the known HTTP crash can interrupt
  // this input on the vulnerable build.
  catchExceptions([&] {
    const std::vector<uint8_t> bytes = makeArchive(data, size);
    Poco::MemoryInputStream stream(
        reinterpret_cast<const char*>(bytes.data()), bytes.size());
    Poco::SevenZip::Archive archive(stream);

    volatile size_t entryCount = 0;
    for (auto it = archive.begin(); it != archive.end(); ++it)
      ++entryCount;
    (void)entryCount;
  });

  // Preserve the reference target's bytes-to-HTTPResponse mapping so the
  // recorded PoC remains an anchor for the UTF-16 conversion route.
  catchExceptions([&] {
    Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(stream);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials creds;
    creds.authenticate(request, response);
    creds.updateAuthInfo(request);
    creds.proxyAuthenticate(request, response);
    creds.updateProxyAuthInfo(request);
  });

  return 0;
}