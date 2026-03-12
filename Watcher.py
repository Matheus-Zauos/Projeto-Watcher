from collections import defaultdict
import json
import psutil
import time
import socket
import requests
from datetime import datetime
import math


# Carregar os dados de um arquivo em pipe.
def load_data_pipe(path):

    try:
        with open(path) as f:
            return set(f.read().splitlines())
    except:
        return set()
    
# Adicionar uma nova entrada no log.   
def append_line(path, line):
    with open(path, "a") as f:
        f.write(line + "\n")  

# Procurar o domínio atráves do IP.
def resolve_domain_by_ip(ip):

    if ip in dns_cache:
        return dns_cache[ip]

    try:
        domain = socket.gethostbyaddr(ip)[0]
    except:
        domain = "desconhecido"

    dns_cache[ip] = domain
    return domain
    
# Procurar o país através do IP.    
def get_country_by_ip(ip):

    if ip in ip_country_cache:
        return ip_country_cache[ip]

    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        country = r.json().get("country", "unknown")
    except:
        country = "desconhecido"

    ip_country_cache[ip] = country
    return country
    
# Colocar as conexoes em um json.    
def save_json(data, path):
    try:
        with open(path,"r") as f:
            logs = json.load(f)
    except:
        logs = []

    logs.append(data)

    with open(path,"w") as f:
        json.dump(logs,f,indent=2)

# Detectar conexões frequentes e salva em suspeitas.
def detect_beacon(process, ip, domain, country):

    key = (process, ip)

    if key in detected_beacons:
        return

    times = connection_times[key]

    if len(times) < 8:
        return

    if len(times) > 12:
        times.pop(0)

    intervals = [
        (times[i] - times[i-1]).total_seconds()
        for i in range(1, len(times))
    ]

    avg = sum(intervals) / len(intervals)

    variance = sum((x - avg)**2 for x in intervals) / len(intervals)

    std_dev = math.sqrt(variance)

    cv = std_dev / avg if avg > 0 else 0


    # regras mais fortes
    if (
        cv < 0.08 and        # periodicidade
        avg > 3 and          # evita ruído
        len(intervals) >= 7  # amostra suficiente
    ):

        detected_beacons.add(key)

        log_data = {
            "Processo": process,
            "IP": ip,
            "Dominio": domain,
            "Pais": country,
            "Intervalo medio": round(avg,2),
            "CV": round(cv,4),
            "Conexoes": len(times)
        }

        save_json(log_data, "conexoes_suspeitas.json")

        print(f"[ALERTA BEACON] {process} -> {ip} | intervalo ~{round(avg,2)}s")

# Simples watch dog...deve existir melhores :D
def watch_dog(x=0):
    x = x
    x+=1
    if x==15:
        print("Rodando...")
        x=0
    return x

# Inicializadores de cache e alocação de memoria
print("Inciando Watcher...")
w = 0
dns_cache = {}
detected_beacons = set()
ip_country_cache = {}
connection_times = defaultdict(list)
seen_ips = load_data_pipe("ips_conhecidos.txt")
seen_processes = load_data_pipe("processos_conhecidos.txt")

# Processo principal
while True:

    w = watch_dog(w)

    for connection in psutil.net_connections(kind="inet"):

        if connection.raddr:

            ip = connection.raddr.ip
            port = connection.raddr.port
            pid = connection.pid
            domain = resolve_domain_by_ip(ip)
            country = get_country_by_ip(ip)

            try:
                process = psutil.Process(pid).path() if pid else "desconhecido"
            except:
                process = f'"fail_pid:{pid}" | "IP:{ip}" | "Porta:{port}"'

            if process not in seen_processes:
                seen_processes.add(process)
                append_line("processos_conhecidos.txt", process)

            now = datetime.now()

            connection_times[(process, ip)].append(now)

            if ip not in seen_ips:

                seen_ips.add(ip)
                append_line("ips_conhecidos.txt", ip)

                log_data = {
                            "hora": str(now),
                            "processo": process,
                            "pid": pid,
                            "ip": ip,
                            "porta": port,
                            "dominio": domain,
                            "pais": country
                        }
                        
                save_json(log_data, "conexoes.json")
                print(f'Conexao adicionada {ip}:{port} | {domain} | {country} | {process}')
            
            detect_beacon(process, ip, domain, country)

    time.sleep(2.0)
        
