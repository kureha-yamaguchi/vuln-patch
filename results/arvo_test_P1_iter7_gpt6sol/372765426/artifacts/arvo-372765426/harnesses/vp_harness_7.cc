#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <sstream>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise authentication after serializing and reparsing the same response.
  try {
    Poco::MemoryInputStream input(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(input);

    std::ostringstream output;
    response.write(output);
    const std::string serialized = output.str();

    Poco::MemoryInputStream replay(serialized.data(), serialized.size());
    Poco::Net::HTTPResponse reparsed;
    reparsed.read(replay);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(reparsed.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, reparsed);
  } catch (const std::exception &) {
  }

  // Preserve the recorded PoC's original bytes-to-API mapping.
  try {
    Poco::MemoryInputStream input(reinterpret_cast<const char *>(data), size);
    Poco::Net::HTTPResponse response;
    response.read(input);

    Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
    request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

    Poco::Net::HTTPCredentials credentials;
    credentials.authenticate(request, response);
  } catch (const std::exception &) {
  }

  return 0;
}