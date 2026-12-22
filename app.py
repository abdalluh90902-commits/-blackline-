@app.route("/api/crash/state")
@login_required
def crash_state():
    round_row, age, duration = get_current_round()

    countdown = max(0, 10 - int(age)) if age < 10 else 0
    elapsed = max(0.0, age - 10)
    crashed = age >= 10 + duration

    multiplier = (
        min(
            float(round_row.crash_at),
            math.exp(elapsed * 0.16)
        )
        if age >= 10 else 1.0
    )

    return jsonify({
        "round": round_row.round_no,
        "phase": (
            "countdown" if age < 10
            else ("ended" if crashed else "live")
        ),
        "countdown": countdown,
        "multiplier": round(multiplier, 2),
        "crash_at": float(round_row.crash_at),
        "age": round(age, 2)
    })
