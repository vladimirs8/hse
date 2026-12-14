"""Проверки на настоящих файлах PCAPNG и PCAP через PyShark."""

import unittest

from main import DATA, count_minutes, read_capture, summarize


class CaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dhcp = read_capture(DATA / "dhcp.pcapng")
        cls.lab = read_capture(DATA / "dns_lab.pcap")
        cls.summary = summarize(DATA / "dns_lab.pcap", cls.lab)

    def test_dhcp_sequence(self):
        names = [row["event"] for row in self.dhcp]
        self.assertEqual(names, [
            "DHCP Discover", "DHCP Offer", "DHCP Request", "DHCP ACK",
        ])
        self.assertEqual(sum(count_minutes(self.dhcp).values()), 0)

    def test_lease(self):
        ack = self.dhcp[-1]
        self.assertEqual(ack["src_ip"], "192.168.0.1")
        self.assertIn("ip=192.168.0.10", ack["details"])
        self.assertIn("lease_s=3600", ack["details"])

    def test_queries_without_responses(self):
        self.assertEqual(self.summary["dns_queries"], 12)
        self.assertEqual(self.summary["events"]["DNS response"], 12)
        self.assertEqual(len(self.summary["queries_by_domain"]), 4)

    def test_empty_minute(self):
        values = list(count_minutes(self.lab).values())
        self.assertEqual(values, [2, 1, 0, 6, 2, 1])

    def test_nxdomain(self):
        self.assertEqual(self.summary["nxdomain_by_domain"],
                         {"missing.example": 3})

    def test_tcp_connection(self):
        tcp = [row for row in self.lab if row["transport"] == "TCP"]
        self.assertEqual([row["event"] for row in tcp],
                         ["TCP SYN", "TCP SYN-ACK", "TCP ACK"])
        self.assertEqual(tcp[0]["dst_ip"], "192.0.2.80")
        self.assertEqual(tcp[0]["dst_port"], 443)


if __name__ == "__main__":
    unittest.main()
