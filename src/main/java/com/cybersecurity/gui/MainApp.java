package com.cybersecurity.gui;
import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;
import javafx.stage.Stage;
public class MainApp extends Application {
@Override
    public void start(Stage stage) {
       // Main layout
        BorderPane root = new BorderPane();
        root.setPadding(new Insets(25));
        root.setStyle("-fx-background-color: #f4f6fa;");
        // Application title
        Label title = new Label("Cybersecurity Log Analyzer");
        title.setFont(Font.font("Arial", 28));
        title.setTextFill(Color.web("#172554"));
        // Subtitle
        Label subtitle = new Label(
                "Parallel Processing and Suspicious Login Detection"
        );
        subtitle.setFont(Font.font("Arial", 14));
        subtitle.setTextFill(Color.web("#64748b"));
        // Welcome message
        Label welcome = new Label(
                "Welcome! Select a log file to begin security analysis."
        );
        welcome.setFont(Font.font("Arial", 16));
        // Browse button (functionality will be added next)
        Button browseButton = new Button("Browse Log File");
        browseButton.setPrefWidth(180);
        browseButton.setPrefHeight(40);
        browseButton.setStyle(
                "-fx-background-color: #2563eb;" +
                "-fx-text-fill: white;" +
                "-fx-font-size: 14px;" +
                "-fx-background-radius: 6;"
        );
        // Dashboard content
        VBox content = new VBox(20);
        content.setAlignment(Pos.CENTER);
        content.getChildren().addAll(welcome, browseButton);
        // Header
        VBox header = new VBox(8);
        header.getChildren().addAll(title, subtitle);
        root.setTop(header);
        root.setCenter(content);
        // Create scene
        Scene scene = new Scene(root, 1100, 700);
        stage.setTitle("Parallel Cybersecurity Log Analyzer");
        stage.setScene(scene);
        stage.setMinWidth(850);
        stage.setMinHeight(600);
        stage.show();
    }
    public static void main(String[] args) {
        launch(args);
    }
}
