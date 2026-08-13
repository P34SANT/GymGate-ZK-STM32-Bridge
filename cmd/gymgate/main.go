package main

import (
	"database/sql"
	"flag"
	"fmt"
	"log"
	"time"

	"gymgate/cmd/gymgate/app"
)

func main() {
	replayFile := flag.String("replay", "",
		"replay attendance events from a SmartSniff .ssp capture instead of sniffing live "+
			"(offline test; no ZK device or STM32 needed)")
	simulate := flag.Bool("simulate", false,
		"don't use a real STM32; pretend every gate command is acknowledged")
	testWeb := flag.Bool("test-web", false,
		"run only the local dashboard with a simulated STM32 (no Ethernet, capture, or COM needed)")
	realSerial := flag.Bool("real-serial", false,
		"in replay mode, drive the real STM32 over the COM port instead of the "+
			"simulated auto-ACK gate (no effect in live mode, which always uses the "+
			"real serial link)")
	flag.Parse()
	if *testWeb && *replayFile != "" {
		log.Fatal("--test-web cannot be combined with --replay")
	}
	if *testWeb && *realSerial {
		log.Fatal("--test-web cannot be combined with --real-serial")
	}

	fmt.Println("================================")
	fmt.Println("          GymGate")
	fmt.Println("================================")
	fmt.Println()

	// Open SQLite database.
	db, err := app.OpenDatabase(app.DatabaseFile)
	if err != nil {
		log.Fatal("Database:", err)
	}
	defer db.Close()

	fmt.Println("Database:", app.DatabaseFile)

	// Set up the STM32 link. Replay defaults to a simulated gate so the
	// ENTER/CLOSE logic can be watched with no hardware attached; -real-serial
	// overrides that so replayed events drive the actual STM32. -simulate forces
	// the simulated gate in any mode.
	simulateSerial := *testWeb || *simulate || (*replayFile != "" && !*realSerial)

	serial := app.NewSerialManager(db)
	if simulateSerial {
		initialMode := "UNKNOWN"
		if *testWeb {
			initialMode = "AUTO"
		}
		serial.EnableSimulation(initialMode)
		fmt.Println("Serial: SIMULATED (auto-ACK, no hardware)")
	} else {
		serial.Start()
		// Replaying into the real gate: wait for COM discovery to finish so the
		// first synthetic events aren't dropped while the ports are still being
		// probed. (Live mode blocks in StartCapture, so it needs no such wait.)
		if *replayFile != "" {
			fmt.Println("Serial: REAL STM32 (replayed events will drive the gate)")
			if !serial.WaitReady(app.SerialWaitTimeout) {
				fmt.Println("Warning: no STM32 detected yet; early events may be dropped until it connects")
			}
		}
	}

	handle := func(event app.AttendanceEvent) {
		app.ProcessAttendance(db, serial, event)
	}

	if *testWeb {
		resetIfNewDay(db)
		go midnightReset(db)
		if err := app.StartDashboard(db, serial); err != nil {
			log.Fatal("Dashboard:", err)
		}
		fmt.Println("Dashboard test mode:", app.DashboardURL)
		fmt.Println("No Ethernet capture or COM device is used. Press Ctrl+C to stop.")
		select {}
	}

	// Offline replay: feed a capture file through the pipeline, then exit.
	if *replayFile != "" {
		if err := app.ReplayFile(*replayFile, handle); err != nil {
			log.Fatal("Replay:", err)
		}
		fmt.Println("Replay complete.")
		return
	}

	// Live mode: clear any stale state left from a previous day, keep everyone
	// reset across midnight while running, then sniff forever.
	resetIfNewDay(db)
	go midnightReset(db)

	if err := app.StartDashboard(db, serial); err != nil {
		log.Fatal("Dashboard:", err)
	}
	fmt.Println("Dashboard:", app.DashboardURL)

	if err := app.StartCapture(handle); err != nil {
		log.Fatal("Capture:", err)
	}
}

// resetIfNewDay clears stale inside/outside state on boot. midnightReset only
// fires when midnight passes while the app is running; if the PC was powered
// off overnight or the app was restarted the next day, that rollover is never
// observed and yesterday's "inside" flags would linger — inverting ENTER/CLOSE
// on each member's first badge. So on startup we compare the most recent event
// in the DB against today, and if the last activity was an earlier calendar
// day, mark everyone OUTSIDE before the first event is handled.
func resetIfNewDay(db *sql.DB) {
	last, err := app.LastEventDate(db)
	if err != nil {
		fmt.Println("Boot reset check failed:", err)
		return
	}

	today := time.Now().Format("2006-01-02")
	if last != "" && last < today {
		if err := app.ResetAllUsers(db); err != nil {
			fmt.Println("Boot reset failed:", err)
		} else {
			fmt.Printf("Boot reset: last activity was %s (before today %s); all users are OUTSIDE\n",
				last, today)
		}
	}
}

// midnightReset marks everyone OUTSIDE once the calendar day changes while the
// app runs. It compares the full date (not just day-of-month) so a month
// boundary landing on the same day number is still detected.
func midnightReset(db *sql.DB) {
	lastDay := time.Now().Format("2006-01-02")

	for {
		time.Sleep(10 * time.Second)

		today := time.Now().Format("2006-01-02")

		if today != lastDay {
			if err := app.ResetAllUsers(db); err != nil {
				fmt.Println("Midnight reset failed:", err)
			} else {
				fmt.Println("Midnight reset: all users are OUTSIDE")
			}

			lastDay = today
		}
	}
}
