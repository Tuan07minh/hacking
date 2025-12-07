
import asyncio
import aiohttp
import time
import matplotlib.pyplot as plt
from collections import defaultdict

URL = "https://shopmanhcuong.com/pro/37885"  
TOTAL_REQUESTS = 1000
CONCURRENT_TASKS = 200

timestamps = []

async def send_request(session):
    try:
        async with session.get(URL) as response:
            if response.status == 200:
                timestamps.append(int(time.time()))
    except:
        pass

async def main():
    connector = aiohttp.TCPConnector(limit=CONCURRENT_TASKS)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [send_request(session) for _ in range(TOTAL_REQUESTS)]
        await asyncio.gather(*tasks)

start_time = time.time()
asyncio.run(main())
end_time = time.time()


rps = defaultdict(int)
for t in timestamps:
    rps[t] += 1

times = sorted(rps.keys())
values = [rps[t] for t in times]

plt.figure(figsize=(10, 5))
plt.plot(times, values, marker='o')
plt.title("Requests Per Second (RPS)")
plt.xlabel("Thời gian (UNIX timestamp)")
plt.ylabel("Số request xử lý")
plt.grid(True)
plt.tight_layout()
plt.show()

print(f"Tổng request thành công: {len(timestamps)}")
print(f"Thời gian chạy: {end_time - start_time:.2f}s")
