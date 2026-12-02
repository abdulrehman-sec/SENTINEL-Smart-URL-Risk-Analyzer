
from flask import Flask, render_template, request, redirect, url_for
from analyzer import analyze_url
from database import (
    create_table,
    save_scan,
    get_scan_history,
    get_dashboard_stats
)
from database import (
    create_table,
    save_scan,
    get_scan_history,
    get_dashboard_stats,
    clear_scan_history
)

app = Flask(__name__)

# Create the database table when the application starts
create_table()


@app.route("/", methods=["GET", "POST"])
def home():

    result = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if url:
            result = analyze_url(url)

            # Save successful analyses to the database
            if result["valid"]:
                save_scan(
                    result["url"],
                    result["domain"],
                    result["score"],
                    result["risk"]
                )

    history = get_scan_history()

    stats = get_dashboard_stats()

    return render_template(
    "index.html",
    result=result,
    history=history,
    stats=stats
)

@app.route("/clear-history", methods=["POST"])
def clear_history():
    clear_scan_history()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)

if __name__ == "__main__":
    app.run(debug=True)
