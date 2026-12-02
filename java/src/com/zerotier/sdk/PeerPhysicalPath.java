/*
 * ZeroTier One - Network Virtualization Everywhere
 * Copyright (C) 2011-2015  ZeroTier, Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * --
 *
 * ZeroTier may be used and distributed under the terms of the GPLv3, which
 * are available at: http://www.gnu.org/licenses/gpl-3.0.html
 *
 * If you would like to embed ZeroTier into a commercial application or
 * redistribute it in a modified binary form, please contact ZeroTier Networks
 * LLC. Start here: http://www.zerotier.com/
 */

package com.zerotier.sdk;

import java.net.InetSocketAddress;

/**
 * Physical network path to a peer
 * <p>
 * Defined in ZeroTierOne.h as ZT_PeerPhysicalPath
 */
public class PeerPhysicalPath {

    private final InetSocketAddress address;

    private final long lastSend;

    private final long lastReceive;

    private final boolean preferred;

    private final long trustedPathId;

    private final float latencyMean;

    private final float latencyVariance;

    private final float packetLossRatio;

    private final float packetErrorRatio;

    private final float relativeQuality;

    private final int assignedFlowCount;

    private final String interfaceName;

    private final long localSocket;

    private final int localPort;

    private final boolean expired;

    private final boolean bonded;

    private final boolean eligible;

    private final int linkSpeed;

    public PeerPhysicalPath(InetSocketAddress address, long lastSend, long lastReceive, boolean preferred) {
        this(address, lastSend, lastReceive, preferred, 0, 0, 0, 0, 0, 0, 0, "", 0, 0, false, false, false, 0);
    }

    public PeerPhysicalPath(InetSocketAddress address, long lastSend, long lastReceive, boolean preferred,
                           long trustedPathId, float latencyMean, float latencyVariance,
                           float packetLossRatio, float packetErrorRatio, float relativeQuality,
                           int assignedFlowCount, String interfaceName, long localSocket, int localPort,
                           boolean expired, boolean bonded, boolean eligible, int linkSpeed) {
        this.address = address;
        if (lastSend < 0) {
            throw new RuntimeException("lastSend < 0: " + lastSend);
        }
        this.lastSend = lastSend;
        if (lastReceive < 0) {
            throw new RuntimeException("lastReceive < 0: " + lastReceive);
        }
        this.lastReceive = lastReceive;
        this.preferred = preferred;
        this.trustedPathId = trustedPathId;
        this.latencyMean = latencyMean;
        this.latencyVariance = latencyVariance;
        this.packetLossRatio = packetLossRatio;
        this.packetErrorRatio = packetErrorRatio;
        this.relativeQuality = relativeQuality;
        this.assignedFlowCount = assignedFlowCount;
        this.interfaceName = interfaceName;
        this.localSocket = localSocket;
        this.localPort = localPort;
        this.expired = expired;
        this.bonded = bonded;
        this.eligible = eligible;
        this.linkSpeed = linkSpeed;
    }

    @Override
    public String toString() {
        return "PeerPhysicalPath(" + address + ", " + lastSend + ", " + lastReceive + ", " + preferred + ")";
    }

    /**
     * Address of endpoint
     */
    public InetSocketAddress getAddress() {
        return address;
    }

    /**
     * Time of last send in milliseconds or 0 for never
     */
    public long getLastSend() {
        return lastSend;
    }

    /**
     * Time of last receive in milliseconds or 0 for never
     */
    public long getLastReceive() {
        return lastReceive;
    }

    /**
     * Is path preferred?
     */
    public boolean isPreferred() {
        return preferred;
    }

    public long getTrustedPathId() { return trustedPathId; }
    public float getLatencyMean() { return latencyMean; }
    public float getLatencyVariance() { return latencyVariance; }
    public float getPacketLossRatio() { return packetLossRatio; }
    public float getPacketErrorRatio() { return packetErrorRatio; }
    public float getRelativeQuality() { return relativeQuality; }
    public int getAssignedFlowCount() { return assignedFlowCount; }
    public String getInterfaceName() { return interfaceName; }
    public long getLocalSocket() { return localSocket; }
    public int getLocalPort() { return localPort; }
    public boolean isExpired() { return expired; }
    public boolean isBonded() { return bonded; }
    public boolean isEligible() { return eligible; }
    public int getLinkSpeed() { return linkSpeed; }
}
