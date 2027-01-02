package db

import (
	"fmt"
	"testing"
	"time"
)

func waitForServerLogCount(t *testing.T, store *Store, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var count int
		if err := store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM server_logs`).Row(&count); err != nil {
			t.Fatal(err)
		}
		if count == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	var count int
	_ = store.NonconcurrentDB().NewQuery(`SELECT COUNT(*) FROM server_logs`).Row(&count)
	t.Fatalf("server_logs count = %d, want %d", count, want)
}

func TestServerLogsBatchFlushRetentionAndSequence(t *testing.T) {
	store := OpenTest(t)
	store.logFlushInterval = 5 * time.Millisecond
	store.logBatchSize = 4
	store.logRetentionLimit = 5
	for index := 0; index < 12; index++ {
		if _, err := store.InsertLog("info", "batch", fmt.Sprintf("line-%02d", index)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	var recent []*DBLog
	for time.Now().Before(deadline) {
		logs, err := store.RecentLogs(10)
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) == 5 && logs[4].Text == "line-11" {
			recent = logs
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(recent) != 5 {
		t.Fatalf("RecentLogs = %+v, want retained window ending at line-11", recent)
	}
	for index := 1; index < len(recent); index++ {
		if recent[index-1].Seq >= recent[index].Seq {
			t.Fatalf("recent logs not ordered by seq: %+v", recent)
		}
	}
	if recent[0].Text != "line-07" || recent[4].Text != "line-11" {
		t.Fatalf("retained log window = %q..%q", recent[0].Text, recent[4].Text)
	}
	before, err := store.ListLogsBefore(recent[2].Seq, 10)
	if err != nil || len(before) != 2 || before[0].Text != "line-07" || before[1].Text != "line-08" {
		t.Fatalf("ListLogsBefore = %+v err=%v", before, err)
	}
	maxSeqBefore := recent[4].Seq
	if _, err := store.InsertLog("info", "batch", "line-12"); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(5 * time.Second)
	var newest *DBLog
	for time.Now().Before(deadline) {
		logs, err := store.RecentLogs(1)
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) == 1 && logs[0].Text == "line-12" {
			newest = logs[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if newest == nil {
		t.Fatal("new log line was not flushed")
	}
	if newest.Seq <= maxSeqBefore {
		t.Fatalf("sequence reused after retention prune: %d <= %d", newest.Seq, maxSeqBefore)
	}
	waitForServerLogCount(t, store, 5)
}

func TestServerLogsTimerFlush(t *testing.T) {
	store := OpenTest(t)
	store.logFlushInterval = 10 * time.Millisecond
	store.logBatchSize = 100
	if _, err := store.InsertLog("warn", "timer", "timer-line"); err != nil {
		t.Fatal(err)
	}
	waitForServerLogCount(t, store, 1)
	logs, err := store.RecentLogs(10)
	if err != nil || len(logs) != 1 || logs[0].Text != "timer-line" {
		t.Fatalf("timer flush logs = %+v err=%v", logs, err)
	}
}

func TestServerLogsBatchSizeFlush(t *testing.T) {
	store := OpenTest(t)
	store.logFlushInterval = time.Hour
	store.logBatchSize = 100
	for index := 0; index < 100; index++ {
		if _, err := store.InsertLog("info", "size", fmt.Sprintf("bulk-%03d", index)); err != nil {
			t.Fatal(err)
		}
	}
	waitForServerLogCount(t, store, 100)
}
