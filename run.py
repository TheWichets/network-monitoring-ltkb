from netmon import scheduler, create_app


def main():
    scheduler.start()
    try:
        app = create_app()
        app.run(host="127.0.0.1", port=5000, use_reloader=False)
    finally:
        scheduler.stop()


if __name__ == "__main__":
    main()