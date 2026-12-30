//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
)

const (
	jobObjectExtendedLimitInformationClass = 9
	jobObjectLimitKillOnJobClose           = 0x00002000
	processSetQuota                        = 0x0100
	processTerminate                       = 0x0001
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

// On amd64 Windows this struct must be exactly 144 bytes.
type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// JobObject binds child processes so Windows kills them when this process exits.
type JobObject struct {
	handle syscall.Handle
}

// NewKillOnCloseJob creates a Job Object configured with KILL_ON_JOB_CLOSE.
func NewKillOnCloseJob() (*JobObject, error) {
	r1, _, err := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateJobObjectW 失败: %v", err)
	}
	h := syscall.Handle(r1)
	var info jobObjectExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose

	ok, _, setErr := procSetInformationJobObject.Call(
		uintptr(h),
		jobObjectExtendedLimitInformationClass,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if ok == 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("SetInformationJobObject 失败: %v", setErr)
	}
	return &JobObject{handle: h}, nil
}

// AssignPID adds a running process PID to the job object.
func (j *JobObject) AssignPID(pid int) error {
	if j == nil || j.handle == 0 {
		return nil
	}
	hProc, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("OpenProcess 失败: %w", err)
	}
	defer syscall.CloseHandle(hProc)

	ok, _, assignErr := procAssignProcessToJobObject.Call(uintptr(j.handle), uintptr(hProc))
	if ok == 0 {
		return fmt.Errorf("AssignProcessToJobObject 失败: %v", assignErr)
	}
	return nil
}

// Close closes the job object handle (which kills assigned processes).
func (j *JobObject) Close() error {
	if j == nil || j.handle == 0 {
		return nil
	}
	err := syscall.CloseHandle(j.handle)
	j.handle = 0
	return err
}
