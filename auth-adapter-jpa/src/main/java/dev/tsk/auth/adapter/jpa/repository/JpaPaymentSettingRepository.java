package dev.tsk.auth.adapter.jpa.repository;

import dev.tsk.auth.adapter.jpa.entity.JpaPaymentSetting;
import org.springframework.data.jpa.repository.JpaRepository;

public interface JpaPaymentSettingRepository extends JpaRepository<JpaPaymentSetting, String> {
}
