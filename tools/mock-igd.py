"""Mock UPnP IGD HTTP server for smoke testing (no real router needed).

Endpoints:
  GET  /desc.xml     -> device description XML with WANIPConnection service
  POST /ctl/IPConn   -> SOAP AddPortMapping / DeletePortMapping / GetExternalIPAddress /
                        GetGenericPortMappingEntry
  GET  /state        -> JSON list of current mappings (for the test to verify)

Usage: python mock-igd.py <port>
"""
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "urn:schemas-upnp-org:service:WANIPConnection:1"
MAPPINGS = []  # list of dict(proto, ext, internal, client, desc, lease)
LAN_IP = "203.0.113.7"

DESC_XML = (
    '<?xml version="1.0"?>'
    '<root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
    "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
    "<serviceList>"
    "<service>"
    "<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>"
    "<controlURL>/ctl/Common</controlURL>"
    "</service>"
    "<service>"
    f"<serviceType>{SERVICE}</serviceType>"
    "<controlURL>/ctl/IPConn</controlURL>"
    "</service>"
    "</serviceList></device></root>"
)


def tag(body, name):
    m = re.search(r"<%s>(.*?)</%s>" % (name, name), body, re.S)
    return m.group(1).strip() if m else ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(self, code, body, ctype="text/xml; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/desc.xml":
            self._send(200, DESC_XML)
        elif self.path == "/state":
            self._send(200, json.dumps(MAPPINGS), "application/json")
        else:
            self._send(404, "")

    def do_POST(self):
        if self.path != "/ctl/IPConn":
            self._send(404, "")
            return
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8", "replace")
        m = re.search(r"<u:([A-Za-z]+)", body)
        action = m.group(1) if m else "Unknown"
        soap = 'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"'
        if action == "GetExternalIPAddress":
            xml = (
                f'<s:Envelope {soap}><s:Body><u:GetExternalIPAddressResponse xmlns:u="{SERVICE}">'
                f"<NewExternalIPAddress>{LAN_IP}</NewExternalIPAddress>"
                "</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
            )
            self._send(200, xml)
        elif action == "AddPortMapping":
            entry = {
                "proto": tag(body, "NewProtocol"),
                "ext": int(tag(body, "NewExternalPort") or 0),
                "internal": int(tag(body, "NewInternalPort") or 0),
                "client": tag(body, "NewInternalClient"),
                "desc": tag(body, "NewPortMappingDescription"),
                "lease": int(tag(body, "NewLeaseDuration") or 0),
            }
            global MAPPINGS
            MAPPINGS = [
                x for x in MAPPINGS if not (x["proto"] == entry["proto"] and x["ext"] == entry["ext"])
            ]
            MAPPINGS.append(entry)
            xml = (
                f'<s:Envelope {soap}><s:Body><u:AddPortMappingResponse xmlns:u="{SERVICE}"/>'
                "</s:Body></s:Envelope>"
            )
            self._send(200, xml)
        elif action == "DeletePortMapping":
            proto = tag(body, "NewProtocol")
            ext = int(tag(body, "NewExternalPort") or 0)
            MAPPINGS[:] = [
                x for x in MAPPINGS if not (x["proto"] == proto and x["ext"] == ext)
            ]
            xml = (
                f'<s:Envelope {soap}><s:Body><u:DeletePortMappingResponse xmlns:u="{SERVICE}"/>'
                "</s:Body></s:Envelope>"
            )
            self._send(200, xml)
        elif action == "GetGenericPortMappingEntry":
            idx = int(tag(body, "NewPortMappingIndex") or 0)
            if idx < len(MAPPINGS):
                e = MAPPINGS[idx]
                xml = (
                    f'<s:Envelope {soap}><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="{SERVICE}">'
                    f"<NewInternalClient>{e['client']}</NewInternalClient>"
                    f"<NewPortMappingDescription>{e['desc']}</NewPortMappingDescription>"
                    "<NewEnabled>1</NewEnabled>"
                    f"<NewLeaseDuration>{e['lease']}</NewLeaseDuration>"
                    f"<NewInternalPort>{e['internal']}</NewInternalPort>"
                    f"<NewExternalPort>{e['ext']}</NewExternalPort>"
                    f"<NewProtocol>{e['proto']}</NewProtocol>"
                    "</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"
                )
                self._send(200, xml)
            else:
                xml = (
                    f'<s:Envelope {soap}><s:Body><s:Fault><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">'
                    "<errorCode>713</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
                )
                self._send(200, xml)
        else:
            self._send(200, f'<s:Envelope {soap}><s:Body><u:{action}Response xmlns:u="{SERVICE}"/></s:Body></s:Envelope>')


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18123
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"mock-igd listening on 127.0.0.1:{port}", flush=True)
    srv.serve_forever()
