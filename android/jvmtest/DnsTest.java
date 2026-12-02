import io.github.dragon12367.bastion.Dns;
import io.github.dragon12367.bastion.Links;

/** Run:  javac -d out ../app/src/main/java/io/github/dragon12367/bastion/{Dns,Links}.java DnsTest.java && java -cp out DnsTest */
public class DnsTest {
    static int failed = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "ok    " : "FAIL  ") + what);
        if (!ok) failed++;
    }

    /** An IPv4/UDP packet from 10.111.222.1:40000 to 10.111.222.2:53 asking for this name (type A). */
    static byte[] ask(String name) {
        java.io.ByteArrayOutputStream d = new java.io.ByteArrayOutputStream();
        d.write(0x12); d.write(0x34); d.write(0x01); d.write(0x00); d.write(0); d.write(1);
        for (int i = 0; i < 6; i++) d.write(0);
        for (String part : name.split("\\.")) { d.write(part.length()); d.write(part.getBytes(), 0, part.length()); }
        d.write(0); d.write(0); d.write(1); d.write(0); d.write(1);
        byte[] dns = d.toByteArray();
        byte[] p = new byte[28 + dns.length];
        p[0] = 0x45; p[2] = (byte) (p.length >> 8); p[3] = (byte) p.length; p[8] = 64; p[9] = 17;
        p[12] = 10; p[13] = 111; p[14] = (byte) 222; p[15] = 1;
        p[16] = 10; p[17] = 111; p[18] = (byte) 222; p[19] = 2;
        p[20] = (byte) (40000 >> 8); p[21] = (byte) 40000; p[22] = 0; p[23] = 53;
        p[24] = (byte) ((8 + dns.length) >> 8); p[25] = (byte) (8 + dns.length);
        System.arraycopy(dns, 0, p, 28, dns.length);
        return p;
    }

    public static void main(String[] a) {
        byte[] p = ask("Login.Evil-Bank.example");
        Dns.Query q = Dns.parse(p, p.length);
        check(q != null && q.name.equals("login.evil-bank.example") && q.srcPort == 40000, "reads the question name and port");

        byte[] no = Dns.refuse(q.payload);
        check(no[0] == 0x12 && no[1] == 0x34 && (no[2] & 0x80) != 0 && (no[3] & 0x0F) == 3 && no[7] == 0, "refusal keeps the id, is an answer, NXDOMAIN, no records");
        check(Dns.name(no).equals("login.evil-bank.example"), "refusal repeats the question");

        byte[] back = Dns.reply(q, no, no.length);
        check(back[12] == 10 && back[15] == 2 && back[19] == 1 && back[21] == 53 && ((back[22] & 0xFF) << 8 | (back[23] & 0xFF)) == 40000, "reply goes from the DNS address back to the app's port");
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += (back[i] & 0xFF) << 8 | (back[i + 1] & 0xFF);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        check(sum == 0xFFFF, "IPv4 header checksum is valid");

        Links.Lists lists = h -> h.equals("evil-bank.example") ? "test list" : null;
        check("test list".equals(Dns.blocked("login.evil-bank.example", lists)), "a subdomain of a listed site is blocked");
        check(Dns.blocked("evil-bank.example.org", lists) == null && Dns.blocked("good.example", lists) == null, "other sites pass");

        p[23] = 54;
        check(Dns.parse(p, p.length) == null, "non-DNS traffic is ignored");
        check(Dns.parse(new byte[10], 10) == null, "a short packet is ignored");
        byte[] bad = ask("a.b");
        bad[28 + 12] = 70;
        check(Dns.parse(bad, bad.length).name.isEmpty(), "a broken name is not read past the packet");

        System.out.println(failed == 0 ? "\nALL PASSED" : "\n" + failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }
}
