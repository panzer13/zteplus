package server

import (
	"net/http"
)

type systemPowerRequest struct {
	Confirm bool `json:"confirm"`
}

type systemPowerResponse struct {
	OK      bool   `json:"ok"`
	Action  string `json:"action"`
	Message string `json:"message"`
}

type systemPowerBackend interface {
	PreparePowerAction(action string) error
}

func (s *Server) handleSystemRestart(w http.ResponseWriter, r *http.Request) {
	s.handleSystemPower(w, r, "restart", s.cfg.Restart, "面板服务正在重启，预计 2–5 秒后自动恢复")
}

func (s *Server) handleSystemReboot(w http.ResponseWriter, r *http.Request) {
	s.handleSystemPower(w, r, "reboot", s.cfg.Reboot, "路由器正在安全保存数据并重启，预计 1–2 分钟后自动恢复")
}

func (s *Server) handleSystemPower(w http.ResponseWriter, r *http.Request, action string, trigger func(), okMsg string) {
	var req systemPowerRequest
	if !decodeJSON(w, r, &req, 1024) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, "confirm_required", "请明确确认重启操作")
		return
	}
	if trigger == nil {
		msg := "当前运行环境不支持此操作"
		if s.cfg.DevMock {
			msg = "演示模式不支持实际重启"
		}
		writeError(w, http.StatusNotImplemented, "unsupported", msg)
		return
	}
	if !s.powerPending.CompareAndSwap(false, true) {
		writeError(w, http.StatusConflict, "power_busy", "系统正在重启中，请勿重复操作")
		return
	}
	accepted := false
	defer func() {
		if !accepted {
			s.powerPending.Store(false)
		}
	}()

	if s.be.UpdateStatus().Pending {
		writeError(w, http.StatusConflict, "update_pending", "新版本正在试运行中，请先确认保留或回退后再重启")
		return
	}
	if !s.backupGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "正在执行备份或恢复操作，请稍后再试")
		return
	}
	defer func() {
		if !accepted {
			s.backupGate.Unlock()
		}
	}()

	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "正在安装、更新或迁移插件，请稍后再试")
		return
	}
	defer func() {
		if !accepted {
			s.rpkgGate.Unlock()
		}
	}()

	if gate, ok := s.be.(interface{ TryPackageWork() (func(), bool) }); ok {
		release, acquired := gate.TryPackageWork()
		if !acquired {
			writeError(w, http.StatusConflict, "busy", "正在执行系统更新或存储操作，请稍后再试")
			return
		}
		defer func() {
			if !accepted {
				release()
			}
		}()
	}

	if pb, ok := s.be.(systemPowerBackend); ok {
		if err := pb.PreparePowerAction(action); err != nil {
			writeError(w, http.StatusConflict, "power_rejected", err.Error())
			return
		}
	}

	accepted = true
	writeJSON(w, http.StatusAccepted, systemPowerResponse{
		OK:      true,
		Action:  action,
		Message: okMsg,
	})
	_ = http.NewResponseController(w).Flush()
	trigger()
}
