import socket
from flask import Flask, render_template_string, jsonify
from scapy.all import ARP, Ether, srp

app = Flask(__name__)

# Укажите диапазон вашей локальной сети
LOCAL_NETWORK = "192.168.1.0/24"

def get_hostname(ip):
    """Попытка получить сетевое имя компьютера по IP"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "Неизвестно"

def scan_network():
    """Сканирование сети с помощью ARP-запросов"""
    print(class_name := f"Сканирование сети {LOCAL_NETWORK}...")
    
    # Создаем ARP-пакет для поиска устройств
    arp = ARP(pdst=LOCAL_NETWORK)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether/arp

    # Отправляем пакет и получаем ответы (таймаут 2 секунды)
    result = srp(packet, timeout=2, verbose=False)[0]

    devices = []
    for sent, received in result:
        ip = received.psrc
        mac = received.hwsrc
        hostname = get_hostname(ip)
        
        devices.append({
            'ip': ip,
            'mac': mac,
            'hostname': hostname
        })
    
    # Сортируем по IP-адресу для удобства
    return sorted(devices, key=lambda x: [int(num) for num in x['ip'].split('.')])

# HTML-шаблон (встроен прямо в код для простоты запуска)
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Мониторинг Локальной Сети</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f4f6f9; margin: 0; padding: 20px; color: #333; }
        .container { max-width: 900px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        h1 { margin-top: 0; color: #2c3e50; border-bottom: 2px solid #ecf0f1; padding-bottom: 10px; }
        .btn { background-color: #3498db; color: white; border: none; padding: 10px 20px; font-size: 16px; border-radius: 4px; cursor: pointer; transition: background 0.3s; }
        .btn:hover { background-color: #2980b9; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background-color: #f8f9fa; color: #2c3e50; }
        tr:hover { background-color: #f1f2f6; }
        .loading { display: none; color: #7f8c8d; font-style: italic; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Устройства в локальной сети</h1>
        <button class="btn" onclick="refreshNetwork()">Сканировать сеть</button>
        <span id="loadingText" class="loading">Сканирование... Пожалуйста, подождите.</span>
        
        <table>
            <thead>
                <tr>
                    <th>IP-Адрес</th>
                    <th>Hostname (Имя ПК)</th>
                    <th>MAC-Адрес</th>
                </tr>
            </thead>
            <tbody id="devices-list">
                <tr>
                    <td colspan="3" style="text-align:center; color:#95a5a6;">Нажмите кнопку для сканирования</td>
                </tr>
            </tbody>
        </table>
    </div>

    <script>
        async function refreshNetwork() {
            const btn = document.querySelector('.btn');
            const loading = document.getElementById('loadingText');
            const tbody = document.getElementById('devices-list');
            
            btn.disabled = true;
            loading.style.display = 'inline';
            
            try {
                const response = await fetch('/api/scan');
                const devices = await response.json();
                
                tbody.innerHTML = '';
                
                if (devices.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="3" style="text-align:center;">Устройства не найдены</td></tr>';
                } else {
                    devices.forEach(dev => {
                        const row = `<tr>
                            <td><strong>${dev.ip}</strong></td>
                            <td>${dev.hostname}</td>
                            <td><code>${dev.mac}</code></td>
                        </tr>`;
                        tbody.innerHTML += row;
                    });
                }
            } catch (error) {
                alert('Ошибка при сканировании сети');
                console.error(error);
            } finally {
                btn.disabled = false;
                loading.style.display = 'none';
            }
        }
    </script>
</body>
</html>
"""

@app.route('/')
def home():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/scan')
def api_scan():
    devices = scan_network()
    return jsonify(devices)

if __name__ == '__main__':
    # Сайт будет доступен по адресу http://localhost:5000 или по IP вашего ПК в сети
    app.run(host='0.0.0.0', port=5000, debug=True)
