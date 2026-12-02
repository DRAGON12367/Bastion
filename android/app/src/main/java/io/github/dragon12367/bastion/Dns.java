package io.github.dragon12367.bastion;

import java.util.Locale;

/** IPv4/UDP DNS packets for the firewall. Pure Java (no Android) so it is tested on a PC: see jvmtest/DnsTest.java. */
public final class Dns {
    private Dns() {}

    /** One DNS question read from a packet that arrived on the firewall's interface. */
    public static final class Query {
        public byte[] src = new byte[4], dst = new byte[4];
        public int srcPort, dstPort;
        public byte[] payload;     // the DNS message itself
        public String name = "";   // lower case, no trailing dot; "" when it could not be read
    }

    /** The DNS question in an IPv4 UDP packet to port 53, or null for anything else (those are dropped). */
    public static Query parse(byte[] p, int len) {
        if (len < 28 || (p[0] >> 4 & 0xF) != 4 || p[9] != 17) return null;
        int ihl = (p[0] & 0xF) * 4, total = u16(p, 2);
        if (ihl < 20 || total > len || total < ihl + 8 || (u16(p, 6) & 0x3FFF) != 0) return null;    // fragments are not DNS questions
        int dport = u16(p, ihl + 2);
        if (dport != 53) return null;
        int udpLen = u16(p, ihl + 4);
        if (udpLen < 8 + 12 || ihl + udpLen > total) return null;
        Query q = new Query();
        System.arraycopy(p, 12, q.src, 0, 4);
        System.arraycopy(p, 16, q.dst, 0, 4);
        q.srcPort = u16(p, ihl);
        q.dstPort = dport;
        q.payload = new byte[udpLen - 8];
        System.arraycopy(p, ihl + 8, q.payload, 0, q.payload.length);
        q.name = name(q.payload);
        return q;
    }

    /** The first question's name in a DNS message, or "". Compression pointers are not allowed in questions, so none are followed. */
    public static String name(byte[] m) {
        if (m.length < 12 || u16(m, 4) < 1) return "";
        StringBuilder s = new StringBuilder();
        int i = 12;
        while (i < m.length) {
            int n = m[i] & 0xFF;
            if (n == 0) return s.toString().toLowerCase(Locale.ROOT);
            if (n > 63 || i + 1 + n > m.length || s.length() + n > 253) return "";
            if (s.length() > 0) s.append('.');
            for (int k = i + 1; k <= i + n; k++) {
                char c = (char) (m[k] & 0xFF);
                if (c < 0x21 || c > 0x7E) return "";
                s.append(c);
            }
            i += n + 1;
        }
        return "";
    }

    /** A "no such site" answer to this question: same id and question, response flag, recursion available, NXDOMAIN, no answers. */
    public static byte[] refuse(byte[] q) {
        int end = 12;
        while (end < q.length && q[end] != 0) end += (q[end] & 0xFF) + 1;
        end = Math.min(q.length, end + 1 + 4);        // the name's last zero byte + type + class
        byte[] r = new byte[end];
        System.arraycopy(q, 0, r, 0, end);
        r[2] = (byte) (0x80 | (q[2] & 0x01));          // QR=1, keep RD
        r[3] = (byte) 0x83;                            // RA=1, RCODE=3 (NXDOMAIN)
        r[4] = 0; r[5] = 1;                            // one question
        for (int k = 6; k < 12; k++) r[k] = 0;         // no answers, authority or extra records
        return r;
    }

    /** Wraps a DNS answer into the IPv4/UDP packet that goes back to the app that asked. */
    public static byte[] reply(Query q, byte[] dns, int len) {
        int total = 20 + 8 + len;
        byte[] p = new byte[total];
        p[0] = 0x45;
        p[2] = (byte) (total >> 8); p[3] = (byte) total;
        p[6] = 0x40;                                   // don't fragment
        p[8] = 64;                                     // time to live
        p[9] = 17;                                     // UDP
        System.arraycopy(q.dst, 0, p, 12, 4);          // from the address the app asked
        System.arraycopy(q.src, 0, p, 16, 4);
        int sum = checksum(p, 0, 20);
        p[10] = (byte) (sum >> 8); p[11] = (byte) sum;
        p[20] = (byte) (q.dstPort >> 8); p[21] = (byte) q.dstPort;
        p[22] = (byte) (q.srcPort >> 8); p[23] = (byte) q.srcPort;
        p[24] = (byte) ((8 + len) >> 8); p[25] = (byte) (8 + len);
        System.arraycopy(dns, 0, p, 28, len);          // UDP checksum 0 = none, which IPv4 allows
        return p;
    }

    /** True when this name or any parent of it (a.b.evil.com -> b.evil.com -> evil.com) is on the list. */
    public static String blocked(String name, Links.Lists lists) {
        String h = name;
        for (int dots = 0; h != null && h.indexOf('.') > 0 && dots < 6; dots++) {
            String why = lists.badSite(h);
            if (why != null) return why;
            h = h.substring(h.indexOf('.') + 1);
        }
        return null;
    }

    static int checksum(byte[] b, int off, int len) {
        long s = 0;
        for (int i = off; i < off + len - 1; i += 2) s += u16(b, i);
        if ((len & 1) == 1) s += (b[off + len - 1] & 0xFF) << 8;
        while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
        return (int) (~s & 0xFFFF);
    }

    static int u16(byte[] b, int i) {
        return (b[i] & 0xFF) << 8 | (b[i + 1] & 0xFF);
    }
}
