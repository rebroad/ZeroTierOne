#ifndef ZT_PEER_JSON_HPP
#define ZT_PEER_JSON_HPP

#include "Bond.hpp"
#include "InetAddress.hpp"
#include "SharedPtr.hpp"
#include "../ext/nlohmann/json.hpp"
#include "../include/ZeroTierOne.h"
#include "../osdep/OSUtils.hpp"

namespace ZeroTier {

inline void peerToJson(nlohmann::json& output, const ZT_Peer* peer, SharedPtr<Bond>& bond, bool isTunneled)
{
	char buffer[256];

	const char* role = "";
	switch (peer->role) {
		case ZT_PEER_ROLE_LEAF:
			role = "LEAF";
			break;
		case ZT_PEER_ROLE_MOON:
			role = "MOON";
			break;
		case ZT_PEER_ROLE_PLANET:
			role = "PLANET";
			break;
	}

	OSUtils::ztsnprintf(buffer, sizeof(buffer), "%.10llx", static_cast<unsigned long long>(peer->address));
	output["address"] = buffer;
	output["versionMajor"] = peer->versionMajor;
	output["versionMinor"] = peer->versionMinor;
	output["versionRev"] = peer->versionRev;
	OSUtils::ztsnprintf(buffer, sizeof(buffer), "%d.%d.%d", peer->versionMajor, peer->versionMinor, peer->versionRev);
	output["version"] = buffer;
	output["latency"] = peer->latency;
	output["role"] = role;
	output["isBonded"] = peer->isBonded;
	output["tunneled"] = isTunneled;
	if (bond && peer->isBonded) {
		output["bondingPolicyCode"] = peer->bondingPolicy;
		output["bondingPolicyStr"] = Bond::getPolicyStrByCode(peer->bondingPolicy);
		output["linkSelectMethod"] = bond->getLinkSelectMethod();
		output["numAliveLinks"] = peer->numAliveLinks;
		output["numTotalLinks"] = peer->numTotalLinks;
		output["failoverInterval"] = bond->getFailoverInterval();
		output["downDelay"] = bond->getDownDelay();
		output["upDelay"] = bond->getUpDelay();
		output["packetsPerLink"] = bond->getPacketsPerLink();
	}

	nlohmann::json paths = nlohmann::json::array();
	for (unsigned int i = 0; i < peer->pathCount; ++i) {
		const int64_t lastSend = peer->paths[i].lastSend;
		const int64_t lastReceive = peer->paths[i].lastReceive;
		nlohmann::json path;
		path["address"] = reinterpret_cast<const InetAddress*>(&(peer->paths[i].address))->toString(buffer);
		path["lastSend"] = (lastSend < 0) ? 0 : lastSend;
		path["lastReceive"] = (lastReceive < 0) ? 0 : lastReceive;
		path["trustedPathId"] = peer->paths[i].trustedPathId;
		path["active"] = (peer->paths[i].expired == 0);
		path["expired"] = (peer->paths[i].expired != 0);
		path["preferred"] = (peer->paths[i].preferred != 0);
		path["localSocket"] = peer->paths[i].localSocket;
		path["localPort"] = peer->paths[i].localPort;
		if (bond && peer->isBonded) {
			const uint64_t now = OSUtils::now();
			path["ifname"] = std::string(peer->paths[i].ifname);
			path["latencyMean"] = peer->paths[i].latencyMean;
			path["latencyVariance"] = peer->paths[i].latencyVariance;
			path["packetLossRatio"] = peer->paths[i].packetLossRatio;
			path["packetErrorRatio"] = peer->paths[i].packetErrorRatio;
			path["assignedFlowCount"] = peer->paths[i].assignedFlowCount;
			path["lastInAge"] = now - lastReceive;
			path["lastOutAge"] = now - lastSend;
			path["bonded"] = peer->paths[i].bonded;
			path["eligible"] = peer->paths[i].eligible;
			path["givenLinkSpeed"] = peer->paths[i].linkSpeed;
			path["relativeQuality"] = peer->paths[i].relativeQuality;
		}
		paths.push_back(path);
	}
	output["paths"] = paths;
}

}

#endif
