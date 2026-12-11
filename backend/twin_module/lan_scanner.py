import socket
import ipaddress
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict
from shared.schemas import CompanyGraph, NetworkNode, NetworkEdge
from shared.utils import slugify_id
from backend.twin_module.topology_discovery import infer_node_profile

COMMON_LAB_PORTS = [22, 80, 135, 139, 443, 445, 3306, 3389, 5432, 8000, 8080, 8501]


def get_local_ip_and_subnet() -> tuple[str, str]:
    """Detects this PC's active LAN IP and /24 subnet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "127.0.0.1"
    finally:
        s.close()

    net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    return local_ip, str(net)


def _probe_host(ip_str: str, ports: List[int], timeout: float = 0.25) -> Dict | None:
    """Checks if a physical PC on the LAN responds on any common port or hostname lookup."""
    open_ports = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip_str, port)) == 0:
                open_ports.append(port)

    hostname = None
    try:
        hostname = socket.gethostbyaddr(ip_str)[0].split(".")[0]
    except Exception:
        pass

    if open_ports or hostname:
        return {"ip": ip_str, "hostname": hostname or ip_str, "open_ports": open_ports}
    return None


def scan_live_lab_topology(
    subnet_cidr: str | None = None,
    company_name: str = "College Lab Live Network",
) -> dict:
    """
    Scans connected physical PCs on the local network and converts them
    into a validated CompanyGraph for immediate Digital Twin simulation.
    """
    local_ip, detected_subnet = get_local_ip_and_subnet()
    target_subnet = subnet_cidr or detected_subnet
    network = ipaddress.IPv4Network(target_subnet, strict=False)

    candidate_ips = [str(ip) for ip in network.hosts()]
    discovered_hosts: List[Dict] = []

    with ThreadPoolExecutor(max_workers=64) as pool:
        futures = [pool.submit(_probe_host, ip, COMMON_LAB_PORTS) for ip in candidate_ips]
        for f in futures:
            res = f.result()
            if res:
                discovered_hosts.append(res)

    if not any(h["ip"] == local_ip for h in discovered_hosts):
        discovered_hosts.insert(0, {"ip": local_ip, "hostname": "Twin-Host-PC", "open_ports": [8501]})

    nodes: List[NetworkNode] = []
    edges: List[NetworkEdge] = []

    gateway_ip = str(list(network.hosts())[0])
    gateway_id = slugify_id(f"host_{gateway_ip}")

    nodes.append(
        NetworkNode(
            id=gateway_id,
            label=f"Lab Router ({gateway_ip})",
            type="firewall",
            tier=1,
            criticality="HIGH",
            is_patched=True,
            mfa_enabled=True,
            edr_active=True,
            vulnerability_score=0.25,
            open_ports=[80, 443],
            hourly_loss=25000,
            customers_impacted=0,
        )
    )

    for host in discovered_hosts:
        ip = host["ip"]
        if ip == gateway_ip:
            continue

        ports_set = set(host["open_ports"])
        profile = infer_node_profile(ip, ports_set)
        node_id = slugify_id(f"host_{ip}")

        nodes.append(
            NetworkNode(
                id=node_id,
                label=f"{host['hostname']} ({ip})",
                type=profile["type"],
                tier=profile["tier"],
                criticality=profile["criticality"],
                is_patched=False,
                mfa_enabled=False,
                edr_active=profile["tier"] >= 3,
                vulnerability_score=profile["vuln"],
                open_ports=host["open_ports"] or [445],
                hourly_loss=profile["loss"],
                customers_impacted=profile["cust"],
            )
        )

        primary_port = host["open_ports"][0] if host["open_ports"] else 445
        proto = "SQL" if primary_port in (1433, 5432, 3306) else ("HTTPS" if primary_port in (443, 8501) else "SMB")
        edges.append(
            NetworkEdge(
                source=gateway_id,
                target=node_id,
                protocol=proto,
                port=primary_port,
                firewall_filtered=(proto == "HTTPS"),
            )
        )

    tier2_nodes = [n for n in nodes if n.tier == 2]
    higher_nodes = [n for n in nodes if n.tier >= 3]
    for src_node in tier2_nodes:
        for dst_node in higher_nodes:
            port = dst_node.open_ports[0] if dst_node.open_ports else 445
            proto = "SQL" if dst_node.type == "database" else "SMB"
            edges.append(
                NetworkEdge(
                    source=src_node.id,
                    target=dst_node.id,
                    protocol=proto,
                    port=port,
                    firewall_filtered=False,
                )
            )

    return CompanyGraph(
        company_id="comp_live_lab",
        company_name=company_name,
        nodes=nodes,
        edges=edges,
    ).model_dump()