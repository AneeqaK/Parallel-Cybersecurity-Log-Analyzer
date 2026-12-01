package com.cybersecurity;

import com.cybersecurity.serial.SerialAnalyzer;

public class Main {

    public static void main(String[] args)
    {
        SerialAnalyzer analyzer =
                new SerialAnalyzer();

        analyzer.analyze();
    }
}