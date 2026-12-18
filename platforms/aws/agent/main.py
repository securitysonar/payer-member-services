"""AgentCore Runtime entry point (direct code deployment)."""

from member_services.app import app

if __name__ == "__main__":
    app.run()
