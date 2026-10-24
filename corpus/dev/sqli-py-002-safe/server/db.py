import aiomysql


class ConnectionManager:
    """Pooled connections; execute_query runs whatever statement it is given."""

    def __init__(self, pool=None):
        self.pool = pool

    async def execute_query(self, session_id: str, sql: str, params=None) -> list[dict]:
        async with self.pool.acquire() as conn:
            async with conn.cursor(aiomysql.DictCursor) as cur:
                await cur.execute(sql, params)
                return await cur.fetchall()
