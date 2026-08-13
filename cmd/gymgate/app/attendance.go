package app

import (
	"database/sql"
	"fmt"
)

// ProcessAttendance decides ENTER vs CLOSE from the user's stored state and
// only flips the state if the STM32 acknowledged the command. Enter and exit
// are indistinguishable on the wire, so the local inside/outside toggle is the
// source of truth.
func ProcessAttendance(
	db *sql.DB,
	serial *SerialManager,
	event AttendanceEvent,
) {
	inside := getUserState(db, event.ID)

	if inside {
		fmt.Println(event.ID, "-> CLOSE")
		if serial.SendAndWaitOK("CLOSE") {
			setUserState(db, event.ID, false)
		}
	} else {
		fmt.Println(event.ID, "-> ENTER")
		if serial.SendAndWaitOK("ENTER") {
			setUserState(db, event.ID, true)
		}
	}
}
