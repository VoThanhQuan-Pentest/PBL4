package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.flarefitness.backend.exception.ServiceUnavailableException;
import java.sql.ResultSet;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.PlatformTransactionManager;

class PostloginPolicyScopeTest {
    @SuppressWarnings("unchecked")
    private PostloginDecisionService service(String mode, int count) throws Exception {
        var jdbc=mock(JdbcTemplate.class);
        var row=mock(ResultSet.class);
        var json=new ObjectMapper();
        when(row.getString("mode")).thenReturn(mode);
        when(row.getString("model_version")).thenReturn(PostloginDecisionPolicy.MODEL);
        when(row.getString("model_manifest_sha256")).thenReturn("a".repeat(64));
        when(row.getLong("version")).thenReturn(7L);
        when(row.getString("account_allowlist_json")).thenReturn(json.writeValueAsString(
                IntStream.range(0,count).mapToObj(i -> "user-customer-scope-"+i).toList()));
        when(jdbc.queryForObject(anyString(),any(RowMapper.class),eq(PostloginDecisionPolicy.ID)))
                .thenAnswer(invocation -> ((RowMapper<PostloginDecisionService.Policy>)invocation.getArgument(1)).mapRow(row,0));
        return new PostloginDecisionService(jdbc,json,null,null,null,null,null,null,
                mock(PlatformTransactionManager.class),true,"a".repeat(64),"/missing-operator-hold.json");
    }

    @Test void eightExplicitObserveAccountsAreAcceptedWithoutEnforcement() throws Exception {
        var policy=service("OBSERVE",8).policy();
        assertThat(policy.mode()).isEqualTo("OBSERVE");
        assertThat(policy.accounts()).hasSize(8);
        assertThat(policy.version()).isEqualTo(7);
    }

    @Test void ninthObserveAccountIsRejected() throws Exception {
        var service=service("OBSERVE",9);
        assertThatThrownBy(service::policy).isInstanceOf(ServiceUnavailableException.class);
    }

    @Test void enforcementCannotBorrowObserveScopeEvenWhenOperatorHoldWouldDowngradeIt() throws Exception {
        var service=service("ENFORCE_LIMITED",4);
        assertThatThrownBy(service::policy).isInstanceOf(ServiceUnavailableException.class);
    }

    @Test void existingSmallScopesAndFailClosedOperatorHoldArePreserved() throws Exception {
        assertThat(service("OBSERVE",2).policy().accounts()).hasSize(2);
        assertThat(service("OFF",3).policy().mode()).isEqualTo("OFF");
        var policy=service("ENFORCE_LIMITED",3).policy();
        assertThat(policy.mode()).isEqualTo("OBSERVE");
        assertThat(policy.accounts()).hasSize(3);
    }
}
