package com.flarefitness.backend.service.siem;

import static org.assertj.core.api.Assertions.*;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;

class AuthInvestigationRulesTest {
    final LocalDateTime at=LocalDateTime.of(2026,10,24,10,0);
    AuthInvestigationRules.Event event(String id,String target,String action,String outcome){return new AuthInvestigationRules.Event(id,id,at,"AUTH",action,outcome,"SUCCESS".equals(outcome)?target:null,target,null,null,"192.0.2.25","Firefox","SUCCESS".equals(outcome)?"session":null,"PASSWORD_CHANGE",null);}
    @Test void fiveIndependentFailuresCreateOneSignalAndSuccessIsLinked(){
        List<AuthInvestigationRules.Event> failures=new ArrayList<>();for(int i=0;i<5;i++)failures.add(event("f"+i,"customer","LOGIN","FAILURE"));
        var duplicate=new ArrayList<>(failures);duplicate.addAll(failures);
        assertThat(AuthInvestigationRules.assess(failures.getLast(),duplicate,true)).extracting(AuthInvestigationRules.Signal::rule).containsExactly("AUTH_BRUTE_TARGET");
        var success=event("success","customer","LOGIN","SUCCESS");var result=AuthInvestigationRules.assess(success,duplicate,true);
        assertThat(result.getFirst().severity()).isEqualTo("HIGH");assertThat(result.getFirst().evidence()).hasSize(6);
    }
    @Test void rateLimitedRequestsAreNotCredentialFailuresAndMissingCoverageCannotAlert(){
        var limited=event("limited","customer","LOGIN","RATE_LIMITED");
        assertThat(AuthInvestigationRules.assess(limited,List.of(limited),true)).isEmpty();
        var failures=new ArrayList<AuthInvestigationRules.Event>();for(int i=0;i<10;i++)failures.add(event("f"+i,"customer","LOGIN","FAILURE"));
        assertThat(AuthInvestigationRules.assess(failures.getLast(),failures,false)).isEmpty();
    }
    @Test void sprayingRequiresTenIndependentTargets(){
        var failures=new ArrayList<AuthInvestigationRules.Event>();for(int i=0;i<10;i++)failures.add(event("f"+i,"target"+i,"LOGIN","FAILURE"));
        assertThat(AuthInvestigationRules.assess(failures.getLast(),failures,true)).extracting(AuthInvestigationRules.Signal::rule).containsExactly("AUTH_PASSWORD_SPRAY");
        assertThat(AuthInvestigationRules.assess(failures.get(8),failures.subList(0,9),true)).isEmpty();
    }
    @Test void aSingleLegitimateLoginOrMobileIpChangeIsNotAnIncident(){
        var login=event("login","customer","LOGIN","SUCCESS");
        assertThat(AuthInvestigationRules.assess(login,List.of(login),true)).isEmpty();
        var mobile=new AuthInvestigationRules.Event("mobile","mobile",at.plusMinutes(1),"HTTP_REQUEST","GET","SUCCESS","customer","customer",null,null,"192.0.2.26","Firefox","session",null,null);
        assertThat(AuthInvestigationRules.assess(mobile,List.of(login,mobile),true)).isEmpty();
    }
    @Test void sensitiveChainRequiresObservedResetAndThreeFailuresBeforeTheSameSession(){
        var failures=new ArrayList<AuthInvestigationRules.Event>();
        for(int i=0;i<3;i++)failures.add(new AuthInvestigationRules.Event("failure"+i,"failure"+i,at.minusMinutes(4).plusSeconds(i),"AUTH","LOGIN","FAILURE",null,"customer",null,null,"192.0.2.25","Firefox",null,null,null));
        var reset=new AuthInvestigationRules.Event("reset","reset",at.minusMinutes(3),"DOMAIN_ACTION","PASSWORD_RESET","SUCCESS","customer","customer",null,null,null,null,null,null,null);
        var login=new AuthInvestigationRules.Event("login","login",at.minusMinutes(2),"AUTH","LOGIN","SUCCESS","customer","customer",null,null,"192.0.2.25","Firefox","session","PASSWORD_CHANGE",null);
        var attempt=new AuthInvestigationRules.Event("attempt","attempt",at.minusMinutes(1),"AUTH_INVESTIGATION","SENSITIVE_EXECUTE","ATTEMPT","customer","customer",null,null,"192.0.2.25","Firefox","session","PASSWORD_CHANGE",null);
        var evidence=new ArrayList<>(failures);evidence.addAll(List.of(reset,login,attempt));
        assertThat(AuthInvestigationRules.assess(attempt,evidence,true)).extracting(AuthInvestigationRules.Signal::rule).containsExactly("AUTH_LOGIN_SENSITIVE_CHAIN");
        assertThat(AuthInvestigationRules.assess(attempt,evidence.stream().filter(e->!e.id().equals("reset")).toList(),true)).isEmpty();
        assertThat(AuthInvestigationRules.assess(attempt,evidence.stream().filter(e->!e.id().equals("failure2")).toList(),true)).isEmpty();
        var futureReset=new AuthInvestigationRules.Event("future-reset","future-reset",at,"DOMAIN_ACTION","PASSWORD_RESET","SUCCESS","customer","customer",null,null,null,null,null,null,null);
        assertThat(AuthInvestigationRules.assess(attempt,List.of(failures.get(0),failures.get(1),failures.get(2),login,attempt,futureReset),true)).isEmpty();
    }
    @Test void otpFailuresAndRevocationAreInvestigationOnly(){
        var failures=new ArrayList<AuthInvestigationRules.Event>();
        for(int i=0;i<3;i++)failures.add(new AuthInvestigationRules.Event("otp"+i,"otp"+i,at,"AUTH","OTP_CHECK","FAILURE","customer","customer",null,null,"192.0.2.25","Firefox","session","PASSWORD_CHANGE","OTP_INVALID"));
        assertThat(AuthInvestigationRules.assess(failures.getLast(),failures,true)).extracting(AuthInvestigationRules.Signal::rule).containsExactly("AUTH_OTP_SENSITIVE_ABUSE");
        var denial=new AuthInvestigationRules.Event("denied","denied",at,"AUTH","SESSION_DENIED","DENIED",null,"customer",null,null,"192.0.2.25","Firefox",null,null,"AUTH_VERSION_REVOKED");
        assertThat(AuthInvestigationRules.assess(denial,List.of(),true)).extracting(AuthInvestigationRules.Signal::rule).containsExactly("AUTH_REVOKED_SESSION_REUSE");
    }
    @Test void interleavedDistinctSessionContextsCreateAnInvestigationSignal(){
        List<AuthInvestigationRules.Event> observations=new ArrayList<>();
        for(int i=0;i<4;i++)observations.add(new AuthInvestigationRules.Event("http"+i,"request"+i,at.plusSeconds(i),"HTTP_REQUEST","READ","SUCCESS","customer","customer",null,null,i%2==0?"192.0.2.25":"192.0.2.26",i%2==0?"CHROMIUM":"FIREFOX",i%2==0?"first-session":"second-session",null,null));
        assertThat(AuthInvestigationRules.assess(observations.getLast(),observations,true)).extracting(AuthInvestigationRules.Signal::rule).containsExactly("AUTH_SESSION_CONTEXT");
    }
    @Test void fingerprintKeyRotationDoesNotTurnFiveUnknownTargetsIntoTen(){
        List<AuthInvestigationRules.Event> failures=new ArrayList<>();
        for(int i=0;i<10;i++)failures.add(new AuthInvestigationRules.Event("failure"+i,"request"+i,at,"AUTH","LOGIN","FAILURE",null,null,String.format("%064x",i),i<5?"key-before":"key-after","192.0.2.25","CHROMIUM",null,null,null));
        assertThat(AuthInvestigationRules.assess(failures.getLast(),failures,true)).isEmpty();
    }

}
