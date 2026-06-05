import requests

urls = ['https://google.com', 'https://github.com', 'https://stackoverflow.com']
for url in urls:
    response = requests.post('http://127.0.0.1:5000/scan', data={'url': url})
    data = response.json()
    print(f'{url}: {data["ai_verdict"]}')