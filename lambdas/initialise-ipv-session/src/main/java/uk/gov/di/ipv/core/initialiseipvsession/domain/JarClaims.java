package uk.gov.di.ipv.core.initialiseipvsession.domain;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

@JsonIgnoreProperties(ignoreUnknown = true)
public record JarClaims(JarUserInfo userinfo) {}
