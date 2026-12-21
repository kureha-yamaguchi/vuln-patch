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
#include <string>

template <class F>
void catchExceptions(const F& func)
{
	try
	{
		func();
	}
	catch (const std::exception&)
	{
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	// Exercise NTLM negotiation with a fuzz-controlled domain before the
	// challenge path. The suffix makes splitUsername treat the input as the
	// domain, rather than discarding it as an unqualified username.
	catchExceptions([&]
	{
		Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
		Poco::Net::HTTPResponse response;
		response.read(stream);

		Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

		Poco::Net::HTTPNTLMCredentials ntlm;
		ntlm.setUsername(
			std::string(reinterpret_cast<const char*>(data), size) + "\\u");
		ntlm.authenticate(request, std::string());
	});

	// Preserve the reference target's byte-to-response mapping and its
	// challenge-authentication call for the recorded seed.
	catchExceptions([&]
	{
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