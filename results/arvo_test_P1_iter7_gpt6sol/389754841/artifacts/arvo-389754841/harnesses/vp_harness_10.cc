#include "Poco/MemoryStream.h"
#include "Poco/Net/EscapeHTMLStream.h"
#include "Poco/Net/HTMLForm.h"
#include "Poco/Net/HTTPCredentials.h"
#include "Poco/Net/HTTPRequest.h"
#include "Poco/Net/HTTPResponse.h"
#include "Poco/Net/OAuth10Credentials.h"
#include "Poco/Net/OAuth20Credentials.h"
#include "Poco/NullStream.h"

#include "Poco/Net/NTLMCredentials.h"
#include "Poco/Net/SMTPClientSession.h"
#include "Poco/Net/ServerSocket.h"
#include "Poco/Net/SocketAddress.h"
#include "Poco/Net/StreamSocket.h"
#include "Poco/Timespan.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <thread>
#include <vector>

namespace {

bool sendAll(Poco::Net::StreamSocket& socket, const std::string& text)
{
	std::size_t sent = 0;
	while (sent < text.size())
	{
		int n = socket.sendBytes(text.data() + sent, static_cast<int>(text.size() - sent));
		if (n <= 0) return false;
		sent += static_cast<std::size_t>(n);
	}
	return true;
}

bool readLine(Poco::Net::StreamSocket& socket, std::string& line)
{
	line.clear();
	for (std::size_t i = 0; i < 4096; ++i)
	{
		char ch;
		if (socket.receiveBytes(&ch, 1) != 1) return false;
		if (ch == '\n') return true;
		if (ch != '\r') line += ch;
	}
	return false;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 8 || size > 4096) return 0;

	// Preserve the reference target's unmodified input-to-HTTPResponse mapping.
	Poco::Net::HTTPResponse response;
	std::string auth;
	try
	{
		Poco::MemoryInputStream stream(reinterpret_cast<const char*>(data), size);
		response.read(stream);
		auth = response.get("WWW-Authenticate");
	}
	catch (const std::exception&)
	{
		return 0;
	}

	std::vector<unsigned char> decoded;
	try
	{
		const std::size_t ntlm = auth.find("NTLM ");
		if (ntlm != std::string::npos)
			decoded = Poco::Net::NTLMCredentials::fromBase64(auth.substr(ntlm + 5));
	}
	catch (const std::exception&)
	{
	}

	// Construct a complete Type-2 message. Its descriptors, flags, challenge,
	// and optional payload come from the fuzz input; only framing is supplied.
	std::vector<unsigned char> challenge(48, 0);
	const unsigned char signature[] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
	std::copy(signature, signature + 8, challenge.begin());
	challenge[8] = 2;

	for (std::size_t i = 0; i < 8; ++i)
		challenge[12 + i] = decoded.size() >= 20 ? decoded[12 + i] : data[i];

	for (std::size_t i = 20; i < 48 && i < decoded.size(); ++i)
		challenge[i] = decoded[i];

	// NTLMv2 support permits otherwise valid challenges to proceed beyond
	// parsing. It does not constrain either fuzz-controlled descriptor.
	challenge[22] |= 0x08;
	if (decoded.size() > 48)
	{
		const std::size_t end = std::min<std::size_t>(decoded.size(), 160);
		challenge.insert(challenge.end(), decoded.begin() + 48, decoded.begin() + end);
	}

	try
	{
		std::string credential("DOMAIN\\");
		credential.append(reinterpret_cast<const char*>(data),
		                  std::min<std::size_t>(size, 24));
		std::string username;
		std::string domain;
		Poco::Net::NTLMCredentials::splitUsername(credential, username, domain);

		// Use the library's Type-1 formatter to verify the SMTP client's
		// negotiation before the mock server supplies its Type-2 challenge.
		Poco::Net::NTLMCredentials::NegotiateMessage negotiate;
		negotiate.domain = domain;
		const std::vector<unsigned char> expected =
			Poco::Net::NTLMCredentials::formatNegotiateMessage(negotiate);
		const std::string encoded =
			Poco::Net::NTLMCredentials::toBase64(challenge);

		Poco::Net::ServerSocket server(
			Poco::Net::SocketAddress("127.0.0.1", 0));
		Poco::Net::StreamSocket client;
		client.connect(Poco::Net::SocketAddress(
			"127.0.0.1", server.address().port()));

		std::thread mock([&] {
			try
			{
				Poco::Net::StreamSocket peer = server.acceptConnection();
				peer.setReceiveTimeout(Poco::Timespan(0, 50000));
				if (!sendAll(peer, "220 localhost ESMTP\r\n")) return;

				int stage = 0;
				for (int command = 0; command < 8; ++command)
				{
					std::string line;
					if (!readLine(peer, line)) return;

					if (line.compare(0, 4, "EHLO") == 0 ||
					    line.compare(0, 4, "HELO") == 0)
					{
						if (!sendAll(peer,
							"250-localhost\r\n250-AUTH NTLM\r\n250 OK\r\n")) return;
						continue;
					}

					if (line.compare(0, 9, "AUTH NTLM") == 0)
					{
						const std::size_t token = line.find_first_not_of(' ', 9);
						if (token == std::string::npos)
						{
							stage = 1;
							if (!sendAll(peer, "334 \r\n")) return;
							continue;
						}
						line.erase(0, token);
					}
					else if (stage != 1)
					{
						if (stage == 2) sendAll(peer, "235 Authentication successful\r\n");
						return;
					}

					std::vector<unsigned char> offered =
						Poco::Net::NTLMCredentials::fromBase64(line);
					if (expected.size() < 12 || offered.size() < 12 ||
					    !std::equal(expected.begin(), expected.begin() + 12,
					                offered.begin()))
					{
						sendAll(peer, "535 Invalid negotiation\r\n");
						return;
					}

					stage = 2;
					sendAll(peer, "334 " + encoded + "\r\n");
				}
			}
			catch (const std::exception&)
			{
			}
		});

		try
		{
			Poco::Net::SMTPClientSession session(client);
			session.open();
			session.login(username, "password",
			              Poco::Net::SMTPClientSession::AUTH_NTLM);
		}
		catch (const std::exception&)
		{
		}
		client.close();
		mock.join();
	}
	catch (const std::exception&)
	{
	}

	// Keep the recorded PoC's original route as an anchor, after the SMTP
	// exchange has driven the same fuzz-derived descriptor through NTLM.
	try
	{
		Poco::Net::HTTPRequest request(Poco::Net::HTTPRequest::HTTP_GET, "/");
		request.setHost(response.get(Poco::Net::HTTPRequest::HOST));

		Poco::Net::HTTPCredentials creds;
		creds.authenticate(request, response);
		creds.updateAuthInfo(request);
		creds.proxyAuthenticate(request, response);
		creds.updateProxyAuthInfo(request);
	}
	catch (const std::exception&)
	{
	}

	return 0;
}