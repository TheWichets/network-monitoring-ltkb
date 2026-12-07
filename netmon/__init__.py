from flask import Flask

def create_app():
    app = Flask(__name__, static_folder="web/static")
    from netmon.web.routes import bp
    app.register_blueprint(bp)
    return app