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
import javafx.stage.FileChooser;
import java.io.File;
import javafx.scene.control.ComboBox;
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
        // Analysis Mode Selection
        Label modeLabel = new Label("Select Analysis Mode:");
        modeLabel.setFont(Font.font("Arial", 16));
        ComboBox<String> modeComboBox = new ComboBox<>();
        modeComboBox.getItems().addAll(
        "Serial Processing",
        "CPU Parallel Processing",
        "CUDA Processing"
);
modeComboBox.setValue("Serial Processing");
// CPU Thread Count Selection
Label threadLabel = new Label("CPU Thread Count:");
threadLabel.setFont(Font.font("Arial", 16));
ComboBox<Integer> threadComboBox = new ComboBox<>();
threadComboBox.getItems().addAll(1, 2, 4, 8, 16);
threadComboBox.setValue(4);
threadComboBox.setPrefWidth(250);
modeComboBox.setPrefWidth(250);
        Label selectedFileLabel = new Label("No file selected");
        selectedFileLabel.setFont(Font.font("Arial", 13));
        selectedFileLabel.setTextFill(Color.web("#475569"));
        browseButton.setOnAction(event -> {
                FileChooser fileChooser = new FileChooser();
                fileChooser.setTitle("Select Log File");
                fileChooser.getExtensionFilters().add(
                        new FileChooser.ExtensionFilter(
                                "Log Files (*.csv, *.txt)", "*.csv", "*.txt"
        )
    );
    File selectedFile = fileChooser.showOpenDialog(stage);
    if (selectedFile != null) {
        String fileName = selectedFile.getName().toLowerCase();
        if (fileName.endsWith(".csv") || fileName.endsWith(".txt")) {
                selectedFileLabel.setText(
                        "Selected file: " + selectedFile.getName()
                 );
    } else {
        selectedFileLabel.setText(
                "Invalid file! Please select CSV or TXT."
        );
    }
} else {
    selectedFileLabel.setText("No file selected");
}
});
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
        content.getChildren().addAll(
        welcome,
        browseButton,
        selectedFileLabel,
        modeLabel,
        modeComboBox,
        threadLabel,
        threadComboBox
);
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
