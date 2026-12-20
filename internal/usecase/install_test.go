package usecase

import (
	"testing"
	"tunnelrouter/internal/domain"
)

type installPrivilege struct {
	fakePriv
	requests int
}

func (p *installPrivilege) ElevateSelf() error { p.requests++; return nil }

func TestInstallKeepsStandardGUIAndConfig(t *testing.T) {
	helper := &fakeHelperService{}
	priv := &installPrivilege{}
	repo := &fakeRepo{cfg: domain.DefaultConfig()}
	repo.cfg.Language = "fa"
	svc, err := NewGatewayService(GatewayDeps{
		Adapters: &fakeAdapters{}, Proxy: &fakeProxy{}, Privilege: priv, HelperService: helper, Repo: repo,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.InstallHelperService(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !helper.available || svc.lastHelperInstID != helper.InstanceID() {
		t.Fatal("service not connected")
	}
	if priv.requests != 0 || svc.transparent.IsAdmin() || svc.repo != repo || svc.Language() != "fa" {
		t.Fatal("install changed the GUI identity or configuration")
	}
}
