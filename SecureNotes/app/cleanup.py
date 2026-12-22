from app.config import load_settings
from app.db import cleanup_expired_records, make_pool, transaction


def main():
    pool = make_pool(load_settings()["database_url"])
    try:
        with transaction(pool) as conn:
            cleanup_expired_records(conn)
        print("Expired records removed")
    finally:
        pool.close()


if __name__ == "__main__":
    main()
