package dev.tsk.payments.model;

/** {@code TEST} accepts only gateway test keys, {@code LIVE} only live keys, so test money and real money never mix. */
public enum PaymentMode { TEST, LIVE }
